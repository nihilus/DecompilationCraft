//! VB5/VB6 PE loader (P-Code).
//!
//! Detects a PE whose bytes/imports indicate VB5!/VB6 (MSVBVM60), then
//! walks the VBHeader -> ProjectInfo -> ObjectTable -> tObject ->
//! ObjectInfo -> ProcDscInfo chain, validating every signature, GUID
//! slot and back-pointer before trusting an offset, and disassembles
//! the P-Code each ProcDscInfo brackets. If validation fails, falls
//! back to the older best-effort heuristic walk, then to a bounded
//! sweep over executable segments; load messages say which path ran.
//!
//! Format sources: sandsprite VB6 File Format Spec
//! (https://sandsprite.com/vbdec/VB6_FileFormat_Spec.html), VB6 P-Code
//! Reference (https://sandsprite.com/vbdec/vbpcode_reference.html) and
//! the ATRAPSLLC/visualbasic-rs header/objecttable/procedure parsers
//! (https://github.com/ATRAPSLLC/visualbasic-rs), both taken from
//! compiled fixtures and MSVBVM60 behaviour.

use super::BinaryFormat;
use crate::model::{Database, Function, PseudoLine};
use std::path::PathBuf;

pub struct VbLoader;

fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn rd32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn is_pe(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
        && rd32(bytes, 0x3c)
            .is_some_and(|pe| bytes.get(pe as usize..pe as usize + 4) == Some(b"PE\0\0"))
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| {
        w.iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn looks_like_vb6(bytes: &[u8]) -> bool {
    // Signature "VB5!" appears in VB5/VB6 images.
    if bytes.windows(4).any(|w| w == b"VB5!") {
        return true;
    }
    if contains_ascii_case_insensitive(bytes, b"MSVBVM60.DLL")
        || contains_ascii_case_insensitive(bytes, b"MSVBVM50.DLL")
    {
        return true;
    }
    if contains_ascii_case_insensitive(bytes, b"VB6!") {
        return true;
    }
    false
}

impl BinaryFormat for VbLoader {
    fn id(&self) -> &'static str {
        "vb6"
    }

    fn name(&self) -> &'static str {
        "VB6 P-Code (PE)"
    }

    fn detect(&self, bytes: &[u8]) -> bool {
        is_pe(bytes) && looks_like_vb6(bytes)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        // Start from a normal PE parse for segments/imports/image base.
        let mut db = super::pe::PeLoader.load(bytes, path.clone())?;
        // Drop PE-export functions decoded as native x86; we'll replace with VB procedures.
        db.functions.clear();
        db.format = "demo".to_string(); // preserve prebuilt VB-style pseudo through finalize
        db.isa = "vb_pcode".to_string();
        db.arch = "VB5/VB6 P-Code".to_string();
        db.load_messages
            .push("[VB6] Visual Basic PE detected (VB5!/MSVBVM60 marker).".to_string());

        let image_base = pe_image_base(bytes).unwrap_or(0);
        let mut proc_addrs: Vec<(u64, String)> = Vec::new();
        let mut validated = false;

        let candidates = find_vb5_signatures(bytes);
        if let Some(&vb_off) = candidates.first() {
            db.load_messages
                .push(format!("[VB6] VB5! signature at file offset 0x{vb_off:X}."));
            let mut msgs = std::mem::take(&mut db.load_messages);
            // A stray "VB5!" in a string must not shadow the real header:
            // try the validated walk at each candidate (bounded).
            let mut first_failure = String::new();
            for &cand in candidates.iter().take(16) {
                let mut trial: Vec<(u64, String)> = Vec::new();
                let mut trial_msgs: Vec<String> = Vec::new();
                match parse_vb5_validated(bytes, cand, image_base, &db, &mut trial, &mut trial_msgs)
                {
                    Ok(_) if !trial.is_empty() => {
                        msgs.extend(trial_msgs);
                        proc_addrs = trial;
                        validated = true;
                        break;
                    }
                    Ok(_) => {
                        if first_failure.is_empty() {
                            first_failure = "walk produced no procedures".to_string();
                        }
                    }
                    Err(reason) => {
                        if first_failure.is_empty() {
                            first_failure = reason;
                        }
                    }
                }
            }
            if !validated {
                msgs.push(format!(
                    "[VB6] validated VB structure walk failed ({first_failure}); \
                     using best-effort heuristic."
                ));
                parse_vb5_best_effort(
                    bytes,
                    candidates[0],
                    image_base,
                    &db,
                    &mut proc_addrs,
                    &mut msgs,
                );
            }
            db.load_messages = msgs;
        } else {
            db.load_messages
                .push("[VB6] No VB5! signature found; falling back to segment sweep.".to_string());
        }

        if proc_addrs.is_empty() {
            if validated || !candidates.is_empty() {
                db.load_messages.push(
                    "[VB6] no procedures from the validated or best-effort VB structure \
                     walk; falling back to segment sweep."
                        .to_string(),
                );
            }
            fallback_sweep(bytes, &mut db);
        } else {
            proc_addrs.sort_by_key(|(a, _)| *a);
            proc_addrs.dedup_by_key(|(a, _)| *a);
            for (i, (addr, name)) in proc_addrs.iter().enumerate() {
                let code = db.bytes_at(*addr, 0x4000);
                if code.is_empty() {
                    continue;
                }
                let instructions = crate::isa::vb_pcode::sweep(&code, *addr);
                let end = instructions
                    .last()
                    .map(|ins| ins.addr + ins.bytes.len() as u64)
                    .unwrap_or(*addr);
                let fname = if name.is_empty() {
                    format!("proc_{:X}", *addr)
                } else {
                    name.clone()
                };
                let pseudo = build_vb_pseudo(&fname, &instructions);
                db.functions.push(Function {
                    addr: *addr,
                    end,
                    name: fname,
                    prototype: format!(
                        "Sub {}()",
                        if name.is_empty() {
                            format!("proc_{:X}", *addr)
                        } else {
                            name.clone()
                        }
                    ),
                    instructions,
                    pseudo,
                    debug_locals: Vec::new(),
                    library: None,
                });
                if i >= 512 {
                    db.load_messages
                        .push("[VB6] procedure limit reached (512).".to_string());
                    break;
                }
            }
            db.load_messages.push(format!(
                "[VB6] parsed {} procedure(s) from {} VB structures.",
                db.functions.len(),
                if validated {
                    "validated"
                } else {
                    "best-effort heuristic"
                }
            ));
        }

        if db.functions.is_empty() {
            db.load_messages
                .push("[VB6] no procedures recovered; creating placeholder.".to_string());
            let addr = db.entry;
            db.functions.push(Function {
                addr,
                end: addr,
                name: "VB6_Entry".to_string(),
                instructions: Vec::new(),
                pseudo: vec![
                    PseudoLine::new(0, "Sub VB6_Entry()", Some(addr)),
                    PseudoLine::new(0, "End Sub", Some(addr)),
                ],
                prototype: "Sub VB6_Entry()".to_string(),
                debug_locals: Vec::new(),
                library: None,
            });
        }

        Ok(db)
    }
}

fn pe_image_base(bytes: &[u8]) -> Option<u64> {
    let pe = rd32(bytes, 0x3c)? as usize;
    if bytes.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let opt = coff + 20;
    let magic = rd16(bytes, opt)?;
    if magic == 0x20b {
        Some(u64::from_le_bytes(
            bytes.get(opt + 24..opt + 32)?.try_into().ok()?,
        ))
    } else {
        Some(rd32(bytes, opt + 28)? as u64)
    }
}

fn find_vb5_signatures(bytes: &[u8]) -> Vec<usize> {
    // The VB header starts with "VB5!" (56 42 35 21); a stray copy in a
    // string must not shadow it, so callers get every candidate.
    bytes
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == b"VB5!")
        .map(|(i, _)| i)
        .collect()
}

fn va_to_file_offset_bytes(
    bytes: &[u8],
    image_base: u64,
    va: u32,
    sections: &[(u32, u32, u32, u32)],
) -> Option<usize> {
    if va == 0 {
        return None;
    }
    let va64 = va as u64;
    let rva = if va64 >= image_base {
        (va64 - image_base) as u32
    } else {
        va
    };
    for &(vaddr, vsize, raw_ptr, raw_size) in sections {
        let span = vsize.max(raw_size);
        if rva >= vaddr && rva < vaddr.saturating_add(span) {
            let off = raw_ptr as usize + (rva - vaddr) as usize;
            if off < bytes.len() {
                return Some(off);
            }
        }
    }
    None
}

fn parse_pe_sections(bytes: &[u8]) -> Vec<(u32, u32, u32, u32)> {
    let mut out = Vec::new();
    let Some(pe) = rd32(bytes, 0x3c) else {
        return out;
    };
    let pe = pe as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return out;
    }
    let coff = pe + 4;
    let Some(nsections) = rd16(bytes, coff + 2) else {
        return out;
    };
    let Some(opt_size) = rd16(bytes, coff + 16) else {
        return out;
    };
    let sec_off = coff + 20 + opt_size as usize;
    for i in 0..nsections as usize {
        let base = sec_off + i * 40;
        let Some(vsize) = rd32(bytes, base + 8) else {
            continue;
        };
        let Some(va) = rd32(bytes, base + 12) else {
            continue;
        };
        let Some(raw_size) = rd32(bytes, base + 16) else {
            continue;
        };
        let Some(raw_ptr) = rd32(bytes, base + 20) else {
            continue;
        };
        out.push((va, vsize, raw_ptr, raw_size));
    }
    out
}

/// File offset and raw-data end for `va`, or `None` if the VA is not
/// inside a section's raw data. Unlike the virtual-size span used by
/// the best-effort walk, validated structures must lie in bytes that
/// are actually present in the file, not in a section's BSS tail.
fn va_raw_range(
    bytes_len: usize,
    image_base: u64,
    va: u32,
    sections: &[(u32, u32, u32, u32)],
) -> Option<(usize, usize)> {
    if va == 0 {
        return None;
    }
    let va64 = u64::from(va);
    let rva = if va64 >= image_base {
        (va64 - image_base) as u32
    } else {
        va
    };
    for &(vaddr, _vsize, raw_ptr, raw_size) in sections {
        if raw_size == 0 {
            continue;
        }
        if rva >= vaddr && rva < vaddr.saturating_add(raw_size) {
            let off = raw_ptr as usize + (rva - vaddr) as usize;
            let end = (raw_ptr as usize)
                .saturating_add(raw_size as usize)
                .min(bytes_len);
            return Some((off, end));
        }
    }
    None
}

/// Map `va` to a file slice of exactly `len` bytes, or `None` if the VA
/// is unmapped, the range would leave its section's raw data, or it
/// would run past the end of the file.
fn va_slice<'a>(
    bytes: &'a [u8],
    image_base: u64,
    va: u32,
    sections: &[(u32, u32, u32, u32)],
    len: usize,
) -> Option<(usize, &'a [u8])> {
    let (off, raw_end) = va_raw_range(bytes.len(), image_base, va, sections)?;
    let end = off.checked_add(len)?;
    if end > raw_end {
        return None;
    }
    Some((off, bytes.get(off..end)?))
}

/// VA as a runtime address: already based, or base + RVA when the stored
/// pointer is RVA-form (the section map accepts both; keep output stable).
fn va_addr(image_base: u64, va: u32) -> u64 {
    let va = u64::from(va);
    if va >= image_base {
        va
    } else {
        image_base + va
    }
}

/// Read a validated NUL-terminated ASCII name at `va`: 1..=255 printable
/// bytes followed by a NUL inside the file. Anything else is rejected so
/// garbage pointers cannot mint plausible-looking module/proc names.
fn va_cstr(
    bytes: &[u8],
    image_base: u64,
    va: u32,
    sections: &[(u32, u32, u32, u32)],
) -> Option<String> {
    let (off, raw_end) = va_raw_range(bytes.len(), image_base, va, sections)?;
    let tail = bytes.get(off..raw_end)?;
    let end = tail.iter().position(|&b| b == 0)?;
    let name = tail.get(..end)?;
    if name.is_empty() || name.len() > 255 || !name.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    String::from_utf8(name.to_vec()).ok()
}

/// Scan executable segments for VB5 method-link thunks
/// (`BA <ProcDscInfo>` = `mov edx, imm32`, in both the form/class
/// `33 C0 BA ... 68 ... C3` and module `BA ... B9 ... FF E1` shapes),
/// grouping each imm32 by the owner VA stored at its target's +0x00.
/// VB5 has no static flat `lpMethods` array (it is a runtime heap
/// pointer, garbage on disk); a thunk imm32 is only grouped here when
/// its target maps and carries that owner back-pointer, and the
/// caller then applies the full ProcDscInfo checks. Sources:
/// sandsprite VB6 P-Code Reference, VB5/VB6 section
/// (https://sandsprite.com/vbdec/vbpcode_reference.html) and VB6 File
/// Format Spec (https://sandsprite.com/vbdec/VB6_FileFormat_Spec.html).
fn scan_mov_edx_thunks(
    bytes: &[u8],
    image_base: u64,
    sections: &[(u32, u32, u32, u32)],
    db: &Database,
) -> std::collections::BTreeMap<u32, Vec<u32>> {
    let mut by_owner: std::collections::BTreeMap<u32, Vec<u32>> = std::collections::BTreeMap::new();
    for seg in &db.segments {
        if !seg.executable {
            continue;
        }
        for w in seg.data.windows(5) {
            if w[0] != 0xBA {
                continue;
            }
            let imm = u32::from_le_bytes(w[1..5].try_into().unwrap_or([0; 4]));
            if imm == 0 {
                continue;
            }
            let Some((_, owner_slice)) = va_slice(bytes, image_base, imm, sections, 4) else {
                continue;
            };
            let Some(owner) = rd32(owner_slice, 0).filter(|&o| o != 0) else {
                continue;
            };
            let list = by_owner.entry(owner).or_default();
            if !list.contains(&imm) {
                list.push(imm);
            }
        }
    }
    by_owner
}

/// Validated VB5/VB6 structure walk (the real on-disk graph; see the
/// sandsprite VB6 File Format Spec
/// (https://sandsprite.com/vbdec/VB6_FileFormat_Spec.html) and P-Code
/// Reference (https://sandsprite.com/vbdec/vbpcode_reference.html),
/// and the ATRAPSLLC/visualbasic-rs header/objecttable/procedure
/// parsers (https://github.com/ATRAPSLLC/visualbasic-rs), both taken
/// from compiled fixtures and MSVBVM60 behaviour):
///
/// ```text
/// VBHeader ("VB5!", 0x78 bytes; aProjectInfo +0x30; reserved GUID at
///   +0x68 is GUID_NULL in every compiled image)
/// -> ProjectInfo/ProjectData (dwVersion +0x00 == 0x1F4; aObjectTable
///    +0x04; lpNativeCode +0x20 == 0 marks a P-Code build)
/// -> ObjectTable (0x54 bytes; Const1 +0x0C == -1, uuid +0x18,
///    fCompileType +0x28 == 0x0A, ObjectCount1 +0x2A, lpObjectArray
///    +0x30, dwIdentifier +0x50 == 2)
/// -> tObject array (stride 0x30, inline records: aObjectInfo +0x00,
///    Const1 +0x04 == -1, aObjectName +0x18, ProcCount +0x1C,
///    aProcNamesArray +0x20, objectType +0x28)
/// -> ObjectInfo/epiModule (0x38 bytes: wRefCount +0x00 == 1,
///    ObjectIndex +0x02, aObjectTable +0x04 and aObject(=tObject)
///    +0x18 back-pointers, NumberOfProcs +0x20, lpMethods +0x24)
/// -> ProcDscInfo/RTMI per method (lpObjectInfo +0x00 back-pointer,
///    cbCode +0x08: the P-Code body is [ProcDscInfo-cbCode, ProcDscInfo),
///    wTotalSize +0x0A == align4(0x18 + primary cleanup-table size))
/// ```
///
/// Every pointer is bounds-checked with its full length before use, the
/// chain sentinels above must match, and each ObjectInfo/ProcDscInfo
/// must point back at its owner. An object or method slot that fails
/// its cross-checks is skipped (Declare slots in a module legitimately
/// hold no ProcDscInfo VA); the walk only reports success when the
/// header chain validates and at least one procedure was recovered
/// from fully validated records. On failure the caller falls back to
/// [`parse_vb5_best_effort`].
fn parse_vb5_validated(
    bytes: &[u8],
    vb_off: usize,
    image_base: u64,
    db: &Database,
    out: &mut Vec<(u64, String)>,
    messages: &mut Vec<String>,
) -> Result<usize, String> {
    const VB_HEADER_SIZE: usize = 0x78;
    const PROJECTDATA_VERSION: u32 = 0x1F4;
    const OBJECTTABLE_SIZE: usize = 0x54;
    const TOBJECT_STRIDE: usize = 0x30;
    const OBJECTINFO_SIZE: usize = 0x38;
    const PROCDSCINFO_HEADER: usize = 0x18;
    const MAX_OBJECTS: usize = 4096;
    const MAX_METHODS: usize = 8192;

    let sections = parse_pe_sections(bytes);
    if sections.is_empty() {
        return Err("no PE sections for VA mapping".to_string());
    }
    // VBHeader: signature, ProjectInfo pointer and the GUID_NULL slot.
    let Some(hdr) = bytes.get(vb_off..vb_off + VB_HEADER_SIZE) else {
        return Err(format!("VBHeader truncated at 0x{vb_off:X}"));
    };
    if hdr.get(0..4) != Some(b"VB5!") {
        return Err("bad VBHeader signature".to_string());
    }
    if hdr
        .get(0x68..0x78)
        .is_none_or(|g| g.iter().any(|&b| b != 0))
    {
        return Err("VBHeader reserved GUID is not GUID_NULL".to_string());
    }
    let Some(project_info_va) = rd32(hdr, 0x30).filter(|&v| v != 0) else {
        return Err("VBHeader aProjectInfo is null".to_string());
    };
    // ProjectInfo: version signature, P-Code gate, ObjectTable pointer.
    let Some((_, pi)) = va_slice(bytes, image_base, project_info_va, &sections, 0x24) else {
        return Err(format!(
            "ProjectInfo VA 0x{project_info_va:08X} does not map with length"
        ));
    };
    if rd32(pi, 0x00) != Some(PROJECTDATA_VERSION) {
        return Err("ProjectInfo version is not 0x1F4".to_string());
    }
    if rd32(pi, 0x20) != Some(0) {
        return Err("native-code build (ProjectInfo lpNativeCode != 0)".to_string());
    }
    let Some(object_table_va) = rd32(pi, 0x04).filter(|&v| v != 0) else {
        return Err("ProjectInfo aObjectTable is null".to_string());
    };
    // ObjectTable: sentinels, uuid, counts, inline tObject array.
    let Some((_, ot)) = va_slice(
        bytes,
        image_base,
        object_table_va,
        &sections,
        OBJECTTABLE_SIZE,
    ) else {
        return Err(format!(
            "ObjectTable VA 0x{object_table_va:08X} does not map with length"
        ));
    };
    if rd32(ot, 0x0C) != Some(0xFFFF_FFFF) {
        return Err("ObjectTable Const1 is not -1".to_string());
    }
    if ot.get(0x18..0x28).is_none_or(|g| g.iter().all(|&b| b == 0)) {
        return Err("ObjectTable uuid is zero".to_string());
    }
    if rd16(ot, 0x28) != Some(0x000A) {
        return Err("ObjectTable compile state is not 0x000A".to_string());
    }
    if rd32(ot, 0x50) != Some(2) {
        return Err("ObjectTable identifier is not 2".to_string());
    }
    let obj_count = rd16(ot, 0x2A).map(usize::from).unwrap_or(0);
    if obj_count == 0 || obj_count > MAX_OBJECTS {
        return Err(format!("ObjectTable object count {obj_count} out of range"));
    }
    let Some(obj_array_va) = rd32(ot, 0x30).filter(|&v| v != 0) else {
        return Err("ObjectTable lpObjectArray is null".to_string());
    };
    let Some(array_len) = obj_count.checked_mul(TOBJECT_STRIDE) else {
        return Err("ObjectTable array length overflows".to_string());
    };
    let Some((_, tobjects)) = va_slice(bytes, image_base, obj_array_va, &sections, array_len)
    else {
        return Err(format!(
            "ObjectTable lpObjectArray VA 0x{obj_array_va:08X} does not map with length"
        ));
    };

    let mut local_msgs: Vec<String> = Vec::new();
    let mut validated_objects = 0usize;
    let mut skipped_objects = 0usize;
    let mut validated_procs = 0usize;
    let mut thunk_procs_by_owner: Option<std::collections::BTreeMap<u32, Vec<u32>>> = None;

    for i in 0..obj_count {
        let Some(tobj) = tobjects.get(i * TOBJECT_STRIDE..(i + 1) * TOBJECT_STRIDE) else {
            skipped_objects += 1;
            continue;
        };
        let Some(tobj_va) = obj_array_va.checked_add((i * TOBJECT_STRIDE) as u32) else {
            skipped_objects += 1;
            continue;
        };
        if rd32(tobj, 0x04) != Some(0xFFFF_FFFF) {
            skipped_objects += 1;
            continue;
        }
        let Some(object_info_va) = rd32(tobj, 0x00).filter(|&v| v != 0) else {
            skipped_objects += 1;
            continue;
        };
        let Some(name_va) = rd32(tobj, 0x18).filter(|&v| v != 0) else {
            skipped_objects += 1;
            continue;
        };
        let Some(obj_name) = va_cstr(bytes, image_base, name_va, &sections) else {
            skipped_objects += 1;
            continue;
        };
        let Some((_, oi)) = va_slice(
            bytes,
            image_base,
            object_info_va,
            &sections,
            OBJECTINFO_SIZE,
        ) else {
            skipped_objects += 1;
            continue;
        };
        // ObjectInfo must be the record this tObject/object-table own.
        if rd16(oi, 0x00) != Some(1)
            || rd16(oi, 0x02) != Some(i as u16)
            || rd32(oi, 0x04) != Some(object_table_va)
            || rd32(oi, 0x18) != Some(tobj_va)
        {
            skipped_objects += 1;
            continue;
        }
        let method_count = rd16(oi, 0x20).map(usize::from).unwrap_or(0);
        if method_count > MAX_METHODS || rd32(tobj, 0x1C) != Some(method_count as u32) {
            skipped_objects += 1;
            continue;
        }
        validated_objects += 1;
        let object_type = rd32(tobj, 0x28).unwrap_or(0);
        if method_count == 0 {
            local_msgs.push(format!(
                "[VB6] validated object {obj_name} (type 0x{object_type:06X}, 0 procedure(s))."
            ));
            continue;
        }
        let Some(methods_len) = method_count.checked_mul(4) else {
            continue;
        };
        // VB6: lpMethods is a static flat array of ProcDscInfo VAs.
        // VB5: lpMethods is a runtime heap pointer (garbage on disk);
        // descriptors survive only as `mov edx, <ProcDscInfo>` thunks,
        // recovered by [`scan_mov_edx_thunks`] and still subject to
        // every ProcDscInfo check below. Thunk order is not trusted
        // to parallel the proc-names array, so thunk-recovered procs
        // are numbered, not named from that array.
        let mut slots: Vec<u32> = Vec::new();
        let mut thunk_recovered = false;
        let flat = rd32(oi, 0x24)
            .filter(|&v| v != 0)
            .and_then(|methods_va| va_slice(bytes, image_base, methods_va, &sections, methods_len));
        if let Some((methods_off, _)) = flat {
            for m in 0..method_count {
                slots.push(rd32(bytes, methods_off + m * 4).unwrap_or(0));
            }
        } else {
            if thunk_procs_by_owner.is_none() {
                thunk_procs_by_owner = Some(scan_mov_edx_thunks(bytes, image_base, &sections, db));
            }
            if let Some(found) = thunk_procs_by_owner
                .as_ref()
                .and_then(|by_owner| by_owner.get(&object_info_va))
            {
                slots = found.clone();
                thunk_recovered = !slots.is_empty();
            }
        }
        if slots.is_empty() {
            continue;
        }
        // Public method names (tObject +0x20): parallel to the flat
        // lpMethods array, a null/0xFFFFFFFF entry marks a private
        // procedure. Modules carry no name array; VB5 thunk recovery
        // carries no trusted name ordering.
        let proc_names_va = rd32(tobj, 0x20).unwrap_or(0);
        let names: Vec<Option<String>> =
            if !thunk_recovered && proc_names_va != 0 && proc_names_va != 0xFFFF_FFFF {
                match va_slice(bytes, image_base, proc_names_va, &sections, methods_len) {
                    Some((names_off, _)) => (0..method_count)
                        .map(|m| {
                            let entry_va = rd32(bytes, names_off + m * 4).unwrap_or(0);
                            if entry_va == 0 || entry_va == 0xFFFF_FFFF {
                                None
                            } else {
                                va_cstr(bytes, image_base, entry_va, &sections)
                            }
                        })
                        .collect(),
                    None => Vec::new(),
                }
            } else {
                Vec::new()
            };

        let mut object_procs = 0usize;
        for (m, &proc_va) in slots.iter().enumerate() {
            if proc_va == 0 {
                continue;
            }
            // ProcDscInfo header plus its primary cleanup-table header.
            let Some((_, dsc)) = va_slice(
                bytes,
                image_base,
                proc_va,
                &sections,
                PROCDSCINFO_HEADER + 0x0C,
            ) else {
                continue;
            };
            if rd32(dsc, 0x00) != Some(object_info_va) {
                continue;
            }
            let cb_code = rd16(dsc, 0x08).map(usize::from).unwrap_or(0);
            let total_size = rd16(dsc, 0x0A).map(usize::from).unwrap_or(0);
            let primary_size = rd16(dsc, PROCDSCINFO_HEADER).map(usize::from).unwrap_or(0);
            // Sources differ on rounding: visualbasic-rs gives
            // align4(0x18 + primary), sandsprite cbHead the exact sum.
            // Accept either; the owner back-pointer above is the
            // load-bearing check.
            let exact_total = PROCDSCINFO_HEADER + primary_size;
            let expected_total = (exact_total + 3) & !3;
            if cb_code == 0
                || primary_size < 0x0C
                || (total_size != expected_total && total_size != exact_total)
            {
                continue;
            }
            let Some(pcode_va) = proc_va.checked_sub(cb_code as u32) else {
                continue;
            };
            let pcode_addr = va_addr(image_base, pcode_va);
            let body_last = pcode_addr + cb_code as u64 - 1;
            if !db
                .segments
                .iter()
                .any(|s| s.executable && s.contains(pcode_addr) && s.contains(body_last))
            {
                continue;
            }
            let proc_name = names.get(m).cloned().flatten();
            let fname = match proc_name {
                Some(p) => format!("{obj_name}_{p}"),
                None => format!("{obj_name}_Proc{}", m + 1),
            };
            out.push((pcode_addr, fname));
            object_procs += 1;
            validated_procs += 1;
        }
        local_msgs.push(format!(
            "[VB6] validated object {obj_name} (type 0x{object_type:06X}, \
             {object_procs} procedure(s))."
        ));
    }

    if validated_procs == 0 {
        return Err(format!(
            "no procedure validated (objects {validated_objects}/{obj_count}, \
             skipped {skipped_objects})"
        ));
    }
    messages.extend(local_msgs);
    messages.push(format!(
        "[VB6] validated VBHeader->ProjectInfo->ObjectTable walk: \
         {validated_objects}/{obj_count} object(s) validated{} and \
         {validated_procs} procedure(s).",
        if skipped_objects > 0 {
            format!(" ({skipped_objects} skipped on failed cross-checks)")
        } else {
            String::new()
        }
    ));
    Ok(validated_procs)
}

fn parse_vb5_best_effort(
    bytes: &[u8],
    vb_off: usize,
    image_base: u64,
    db: &Database,
    out: &mut Vec<(u64, String)>,
    messages: &mut Vec<String>,
) {
    let sections = parse_pe_sections(bytes);
    // VB Header: project info pointer is commonly at +0x30 (u32 VA).
    let Some(project_info_va) = rd32(bytes, vb_off + 0x30) else {
        return;
    };
    let Some(pi_off) = va_to_file_offset_bytes(bytes, image_base, project_info_va, &sections)
    else {
        messages.push(format!(
            "[VB6] could not map ProjectInfo VA 0x{project_info_va:08X}."
        ));
        return;
    };
    // Object table pointer is commonly at +0x04 in ProjectInfo.
    let Some(obj_table_va) = rd32(bytes, pi_off + 0x04) else {
        return;
    };
    let Some(ot_off) = va_to_file_offset_bytes(bytes, image_base, obj_table_va, &sections) else {
        messages.push(format!(
            "[VB6] could not map ObjectTable VA 0x{obj_table_va:08X}."
        ));
        return;
    };

    // ObjectTable layout (best-effort):
    // +0x2A (u16) ObjectCount
    // +0x30 (u32) lpPublicObjectDescs (pointer to array of pointers)
    let Some(obj_count) = rd16(bytes, ot_off + 0x2A) else {
        return;
    };
    let Some(obj_desc_arr_va) = rd32(bytes, ot_off + 0x30) else {
        return;
    };
    let Some(obj_desc_arr_off) =
        va_to_file_offset_bytes(bytes, image_base, obj_desc_arr_va, &sections)
    else {
        messages.push(format!(
            "[VB6] could not map ObjectDesc array VA 0x{obj_desc_arr_va:08X}."
        ));
        return;
    };

    let count = (obj_count as usize).min(256);
    messages.push(format!("[VB6] ObjectTable objects={count} (best-effort)."));

    for i in 0..count {
        let ptr_off = obj_desc_arr_off + i * 4;
        let Some(obj_desc_va) = rd32(bytes, ptr_off) else {
            continue;
        };
        if obj_desc_va == 0 {
            continue;
        }
        let Some(obj_desc_off) = va_to_file_offset_bytes(bytes, image_base, obj_desc_va, &sections)
        else {
            continue;
        };
        // PublicBytes/ObjectInfo pointer is commonly at +0x0C in Object descriptor.
        let Some(obj_info_va) = rd32(bytes, obj_desc_off + 0x0C) else {
            continue;
        };
        if obj_info_va == 0 {
            continue;
        }
        let Some(obj_info_off) = va_to_file_offset_bytes(bytes, image_base, obj_info_va, &sections)
        else {
            continue;
        };

        // ObjectInfo: method count at +0x0C (u16) in common layout, proc table at +0x28.
        let method_count = rd16(bytes, obj_info_off + 0x0C).unwrap_or(0) as usize;
        let proc_table_va = rd32(bytes, obj_info_off + 0x28).unwrap_or(0);
        if method_count == 0 || proc_table_va == 0 {
            continue;
        }
        let Some(proc_table_off) =
            va_to_file_offset_bytes(bytes, image_base, proc_table_va, &sections)
        else {
            continue;
        };

        let methods = method_count.min(512);
        for m in 0..methods {
            let entry_off = proc_table_off + m * 4;
            let Some(proc_va) = rd32(bytes, entry_off) else {
                continue;
            };
            if proc_va == 0 {
                continue;
            }
            if let Some(pcode_va) = resolve_pcode_va(bytes, image_base, proc_va, &sections) {
                let pcode_rva = if (pcode_va as u64) >= image_base {
                    pcode_va as u64 - image_base
                } else {
                    pcode_va as u64
                };
                let addr = image_base + pcode_rva;
                if db.segments.iter().any(|s| s.contains(addr)) {
                    out.push((addr, format!("Proc_{}_{}", i + 1, m + 1)));
                }
            } else {
                let rva = if (proc_va as u64) >= image_base {
                    proc_va as u64 - image_base
                } else {
                    proc_va as u64
                };
                let addr = image_base + rva;
                if db.segments.iter().any(|s| s.contains(addr)) {
                    out.push((addr, format!("Proc_{}_{}", i + 1, m + 1)));
                }
            }
        }
    }
}

fn resolve_pcode_va(
    bytes: &[u8],
    image_base: u64,
    proc_va: u32,
    sections: &[(u32, u32, u32, u32)],
) -> Option<u32> {
    let off = va_to_file_offset_bytes(bytes, image_base, proc_va, sections)?;
    let b0 = *bytes.get(off)?;
    if b0 == 0x68 && off + 5 <= bytes.len() {
        // push imm32
        let imm = rd32(bytes, off + 1)?;
        if let Some(desc_off) = va_to_file_offset_bytes(bytes, image_base, imm, sections) {
            for cand_off in [0x08usize, 0x0A, 0x0C, 0x00, 0x04] {
                let Some(cand) = rd32(bytes, desc_off + cand_off) else {
                    continue;
                };
                if cand == 0 {
                    continue;
                }
                if va_to_file_offset_bytes(bytes, image_base, cand, sections).is_some() {
                    return Some(cand);
                }
            }
        }
    }
    for cand_off in [0x04usize, 0x08, 0x0C] {
        let Some(cand) = rd32(bytes, off + cand_off) else {
            continue;
        };
        if cand == 0 {
            continue;
        }
        if va_to_file_offset_bytes(bytes, image_base, cand, sections).is_some() {
            return Some(cand);
        }
    }
    None
}

fn fallback_sweep(bytes: &[u8], db: &mut Database) {
    // Disassemble executable segments as p-code streams, split on ExitProc*.
    let mut found_any = false;
    for seg in db.segments.clone() {
        if !seg.executable || seg.data.is_empty() {
            continue;
        }
        let max = seg.data.len().min(0x20000);
        let mut off = 0usize;
        let mut proc_idx = 0usize;
        while off < max {
            let addr = seg.addr + off as u64;
            let chunk = &seg.data[off..max];
            let instructions = crate::isa::vb_pcode::sweep(chunk, addr);
            if instructions.is_empty() {
                off += 1;
                continue;
            }
            let end = instructions
                .last()
                .map(|ins| ins.addr + ins.bytes.len() as u64)
                .unwrap_or(addr);
            let size = (end - addr) as usize;
            if size == 0 {
                off += 1;
                continue;
            }
            proc_idx += 1;
            let name = format!("pcode_{:X}", addr);
            let pseudo = build_vb_pseudo(&name, &instructions);
            db.functions.push(Function {
                addr,
                end,
                name: name.clone(),
                prototype: format!("Sub {}()", name),
                instructions,
                pseudo,
                debug_locals: Vec::new(),
                library: None,
            });
            found_any = true;
            off += size;
            if proc_idx >= 128 {
                db.load_messages.push(
                    "[VB6] fallback sweep limit reached (128 procedures per segment).".to_string(),
                );
                break;
            }
        }
    }
    if !found_any {
        let max = bytes.len().min(0x10000);
        let instructions = crate::isa::vb_pcode::sweep(&bytes[..max], 0);
        let end = instructions
            .last()
            .map(|i| i.addr + i.bytes.len() as u64)
            .unwrap_or(0);
        let name = "pcode_0".to_string();
        let pseudo = build_vb_pseudo(&name, &instructions);
        db.functions.push(Function {
            addr: 0,
            end,
            name: name.clone(),
            prototype: "Sub pcode_0()".to_string(),
            instructions,
            pseudo,
            debug_locals: Vec::new(),
            library: None,
        });
    }
}

fn build_vb_pseudo(name: &str, instructions: &[crate::model::Instruction]) -> Vec<PseudoLine> {
    let mut out = Vec::new();
    out.push(PseudoLine::new(
        0,
        format!("Sub {}()", name),
        instructions.first().map(|i| i.addr),
    ));
    if instructions.is_empty() {
        out.push(PseudoLine::new(1, "' no P-Code bytes decoded", None));
        out.push(PseudoLine::new(0, "End Sub", None));
        return out;
    }
    for ins in instructions {
        let vb = match ins.mnemonic.as_str() {
            "LitStr" => format!("PushStr {}", ins.operands),
            "LitI2" => format!("PushI2 {}", ins.operands),
            "LitI4" => format!("PushI4 {}", ins.operands),
            "ConcatStr" => "ConcatStr".to_string(),
            "EqStr" => "EqStr".to_string(),
            "NeStr" => "NeStr".to_string(),
            "LtStr" => "LtStr".to_string(),
            "LeStr" => "LeStr".to_string(),
            "GtStr" => "GtStr".to_string(),
            "GeStr" => "GeStr".to_string(),
            "Call" | "ImpAdCallHresult" | "VCallHresult" | "ThisVCallHresult" | "ThisVCall"
            | "ArgsCall" | "CallFunc" => {
                if ins.operands.is_empty() {
                    "Call".to_string()
                } else {
                    format!("Call {}", ins.operands)
                }
            }
            "ExitProcHresult" | "ExitProcI2" | "ExitProcR4" | "ExitProcCy" => {
                "Exit Sub".to_string()
            }
            "RetCall" => "Return".to_string(),
            "BranchF" | "IfFalse" => format!("IfFalse {}", ins.operands),
            "BranchT" | "IfTrue" => format!("IfTrue {}", ins.operands),
            "Branch" => format!("GoTo {}", ins.operands),
            "Loop" | "ForNextCheck" => format!("Loop {}", ins.operands),
            _ => {
                if ins.operands.is_empty() {
                    ins.mnemonic.clone()
                } else {
                    format!("{} {}", ins.mnemonic, ins.operands)
                }
            }
        };
        out.push(PseudoLine::new(1, vb, Some(ins.addr)));
    }
    if !out
        .last()
        .is_some_and(|l| l.text == "End Sub" || l.text == "Exit Sub")
    {
        out.push(PseudoLine::new(
            0,
            "End Sub",
            instructions.last().map(|i| i.addr),
        ));
    } else if out.last().is_some_and(|l| l.text == "Exit Sub") {
        if let Some(last) = out.last_mut() {
            last.text = "End Sub".to_string();
            last.indent = 0;
        }
    }
    out
}
