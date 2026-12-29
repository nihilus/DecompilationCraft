//! `.eh_frame` FDE seeding and C++ exception-handling metadata.

use super::headers::{Section, Sym};
use crate::model::Database;

const MAX_EH_FRAME_FDES: usize = 65536;

/// FDE `(start, size)` pairs from the `.eh_frame` section whose whole
/// range lies in an executable segment. Reuses
/// `crate::seh::parse_eh_frame_at` (CIE resolution, DW_EH_PE decoding,
/// bounds checks) with the section VA as base so pc-relative FDEs in
/// real images resolve; `db.debug_sections` drops that VA. The seh
/// parser is little-endian and exposes no FDE cap, so big-endian
/// sections are skipped and the count is capped here. `.debug_frame`
/// is deliberately not a fallback: its CIE_id spelling differs from
/// `.eh_frame`'s, so the seh walker would misread its CIEs as FDEs.
pub(super) fn eh_frame_function_candidates(
    db: &Database,
    sections: &[Section],
    bytes: &[u8],
    is64: bool,
    le: bool,
) -> Vec<(u64, u64)> {
    if !le {
        return Vec::new();
    }
    let Some(sec) = sections.iter().find(|s| s.name == ".eh_frame") else {
        return Vec::new();
    };
    if sec.size == 0 {
        return Vec::new();
    }
    let Some(data) = sec
        .offset
        .checked_add(sec.size)
        .and_then(|end| bytes.get(sec.offset as usize..end as usize))
    else {
        return Vec::new();
    };
    let addr_size = if is64 { 8 } else { 4 };
    let fdes = crate::seh::parse_eh_frame_at(data, addr_size, sec.addr);
    let mut out: Vec<(u64, u64)> = Vec::new();
    for fde in fdes.into_iter().take(MAX_EH_FRAME_FDES) {
        let (start, end) = (fde.start, fde.end);
        if start == 0 || end <= start {
            continue;
        }
        let in_exec_segment = db
            .segments
            .iter()
            .any(|seg| seg.executable && seg.contains(start) && end <= seg.end());
        if !in_exec_segment {
            continue;
        }
        if out.iter().any(|(addr, _)| *addr == start) {
            continue;
        }
        out.push((start, end - start));
    }
    out
}

pub(super) fn detect_cpp_exception_handling(
    db: &mut Database,
    bytes: &[u8],
    sections: &[Section],
    syms: &[Sym],
) {
    // .eh_frame/.eh_frame_hdr are emitted for plain C too, so the section
    // alone never triggers this: a personality/C++ ABI marker is required.
    let has_eh_frame = sections
        .iter()
        .any(|s| s.name == ".eh_frame_hdr" || s.name == ".eh_frame");
    if !has_eh_frame {
        return;
    }
    const STRONG_MARKERS: [&str; 5] = [
        "__gxx_personality_v0",
        "__gcc_personality_v0",
        "__cxa_begin_catch",
        "__cxa_throw",
        "__clang_call_terminate",
    ];
    // _ZTV = vtable, _ZTI = typeinfo, _ZTS = typeinfo name.
    const MANGLED_PREFIXES: [&str; 3] = ["_ZTV", "_ZTI", "_ZTS"];
    const ALL_MARKERS: [&str; 9] = [
        "__gxx_personality_v0",
        "__gcc_personality_v0",
        "__cxa_begin_catch",
        "__cxa_throw",
        "__clang_call_terminate",
        "_ZTV",
        "_ZTI",
        "_ZTS",
        "_Unwind_Resume",
    ];

    let mut found: Vec<&'static str> = Vec::new();
    let mut consider = |name: &str| {
        for marker in STRONG_MARKERS {
            if name.contains(marker) && !found.contains(&marker) {
                found.push(marker);
            }
        }
        for prefix in MANGLED_PREFIXES {
            if name.contains(prefix) && !found.contains(&prefix) {
                found.push(prefix);
            }
        }
        if name.contains("_Unwind_Resume") && !found.contains(&"_Unwind_Resume") {
            found.push("_Unwind_Resume");
        }
    };
    for sym in syms {
        consider(&sym.name);
    }
    for imp in &db.imports {
        consider(&imp.name);
    }
    for f in &db.functions {
        consider(&f.name);
    }
    for s in &db.strings {
        consider(&s.text);
    }
    // String tables / read-only data may hold names no symbol was parsed
    // for (e.g. typeinfo name strings); scan them as raw bytes.
    for sec in sections {
        let in_string_section =
            sec.name.contains("strtab") || sec.name == ".rodata" || sec.name == ".comment";
        if !in_string_section || sec.size == 0 {
            continue;
        }
        let Some(data) = sec
            .offset
            .checked_add(sec.size)
            .and_then(|end| bytes.get(sec.offset as usize..end as usize))
        else {
            continue;
        };
        for marker in ALL_MARKERS {
            if bytes_contain(data, marker.as_bytes()) && !found.contains(&marker) {
                found.push(marker);
            }
        }
    }
    // `_Unwind_Resume` alone is not C++ evidence: Rust (and other
    // unwinding runtimes) reference it via panic/EH support without
    // any C++ personality, vtable or typeinfo.
    let has_strong_marker = found
        .iter()
        .any(|m| STRONG_MARKERS.contains(m) || MANGLED_PREFIXES.contains(m));
    if !has_strong_marker || db.load_messages.iter().any(|m| m.starts_with("[C++]")) {
        return;
    }
    let markers: Vec<&str> = ALL_MARKERS
        .iter()
        .copied()
        .filter(|m| found.contains(m))
        .collect();
    let mut compiler = db.compiler.take();
    match &mut compiler {
        Some(c) if !c.contains("C++") => {
            c.push_str(" — C++ (libstdc++/EH symbols detected)");
        }
        Some(_) => {}
        None => compiler = Some("C++ (libstdc++/EH symbols detected)".to_string()),
    }
    db.compiler = compiler;
    db.load_messages.push(format!(
        "[C++] exception-handling metadata detected ({})",
        markers.join(", ")
    ));
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}
