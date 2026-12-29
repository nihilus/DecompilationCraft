//! Compiler, assembler and calling-convention detection.

use super::headers::{Reader, Section};
use super::push_load_message;
use crate::model::Database;

pub(super) fn detect_compiler_assembler_abi(
    db: &mut Database,
    bytes: &[u8],
    sections: &[Section],
    r: &Reader<'_>,
) {
    let mut comments: Vec<String> = Vec::new();
    for sec in sections {
        let name = sec.name.as_str();
        let interesting = name == ".comment" || name.starts_with(".note") || name == ".interp";
        if !interesting || sec.size == 0 {
            continue;
        }
        let Some(data) = sec
            .offset
            .checked_add(sec.size)
            .and_then(|end| bytes.get(sec.offset as usize..end as usize))
        else {
            continue;
        };
        // Split on NULs and also collect printable runs.
        for part in data.split(|&b| b == 0) {
            if part.len() < 4 {
                continue;
            }
            let s = String::from_utf8_lossy(part);
            let trimmed = s
                .trim()
                .trim_matches(|c: char| !c.is_ascii_graphic() && c != ' ');
            if trimmed.len() >= 4 {
                comments.push(trimmed.to_string());
            }
        }
    }
    // Also a fallback: scan whole .comment-like content as one string for patterns.
    let joined = comments.join("\n");

    // Compiler detection (prefer specific/versioned strings).
    let mut compiler: Option<String> = None;
    for line in &comments {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if l.contains("rustc") || l.contains("Rustc") {
            // e.g. "rustc version 1.76.0 (...)" or "Rustc ..."
            compiler = Some(normalize_tool_id(l, "rustc"));
            break;
        }
    }
    if compiler.is_none() {
        for line in &comments {
            let ll = line.trim().to_lowercase();
            if ll.contains("metrowerks")
                || ll.contains("codewarrior")
                || ll.contains("codewarrior for")
                || ll.contains("mwms")
                || ll.contains("__cw")
                || ll.contains("mwld")
            {
                compiler = Some("Metrowerks CodeWarrior".to_string());
                break;
            }
        }
    }
    if compiler.is_none() {
        for line in &comments {
            let l = line.trim();
            if l.contains("clang version") {
                compiler = Some(normalize_tool_id(l, "clang"));
                break;
            }
        }
    }
    if compiler.is_none() {
        for line in &comments {
            let l = line.trim();
            if l.starts_with("GCC:")
                || l.contains("GCC:")
                || (l.contains("GNU C") && l.contains("GCC"))
            {
                compiler = Some(normalize_tool_id(l, "GCC"));
                break;
            }
        }
    }
    // Generic fallback patterns.
    if compiler.is_none() {
        if joined.contains("clang version") {
            compiler = Some("clang".to_string());
        } else if joined.contains("GCC:") || joined.contains("GCC ") {
            compiler = Some("GCC".to_string());
        }
    }
    if compiler.is_none() {
        // Weak whole-binary string signatures for a stripped
        // `.comment`: only when the strong signals above found
        // nothing, and kept `(inferred)` for the DWARF producer.
        if let Some(sig) = string_signature_compiler(bytes, sections) {
            push_load_message(db, format!("[ELF] compiler from string signature: {sig}"));
            compiler = Some(sig);
        }
    }
    db.compiler = compiler;

    // Shared assembler pass: explicit banners / sections first, then
    // compiler-correlated `(inferred)` fallback. When `.comment` was
    // stripped, only explicit evidence (e.g. DWARF producer via
    // `apply_dwarf_producer`) may name the assembler.
    let section_names: Vec<String> = sections
        .iter()
        .map(|s| s.name.as_str().to_string())
        .collect();
    if !comments.is_empty() || section_names.iter().any(|n| n == ".note.GNU-stack") {
        db.assembler = crate::formats::assembler::identify_assembler(
            &crate::formats::assembler::AssemblerEvidence {
                banners: &comments,
                sections: &section_names,
                rich_products: &[],
                compiler: db.compiler.as_deref(),
                isa: &db.isa,
                msvc_link: false,
            },
        );
    }

    // Calling convention / ABI from format, ISA and ELF e_flags.
    db.calling_convention = Some(
        crate::decompiler::abi::rules_for(&db)
            .map(|rules| rules.name)
            .unwrap_or_else(|| calling_convention_for_elf(&db.isa, r.is64))
            .to_string(),
    );
}

/// Bounded printable-string sweep of `.comment` and the read-only
/// sections for the shared string-signature table: at most 4 MiB
/// scanned and 20_000 strings kept, so a hostile section header
/// cannot force unbounded work.
fn string_signature_compiler(bytes: &[u8], sections: &[Section]) -> Option<String> {
    const MAX_SCAN_BYTES: usize = 4 * 1024 * 1024;
    const MAX_STRINGS: usize = 20_000;
    let mut texts: Vec<String> = Vec::new();
    let mut scanned = 0usize;
    for sec in sections {
        let name = sec.name.as_str();
        if !(name == ".comment" || name.starts_with(".rodata")) || sec.size == 0 {
            continue;
        }
        let (Ok(start), Ok(size)) = (usize::try_from(sec.offset), usize::try_from(sec.size)) else {
            continue;
        };
        let Some(end) = start.checked_add(size) else {
            continue;
        };
        let Some(data) = bytes.get(start..end) else {
            continue;
        };
        let take = data.len().min(MAX_SCAN_BYTES - scanned);
        let room = MAX_STRINGS - texts.len();
        texts.extend(
            crate::formats::scan_ascii_strings(&data[..take], 0, take, room)
                .into_iter()
                .map(|s| s.text),
        );
        scanned += take;
        if scanned >= MAX_SCAN_BYTES || texts.len() >= MAX_STRINGS {
            break;
        }
    }
    crate::formats::compiler_from_string_signatures(&texts)
}

fn normalize_tool_id(line: &str, kind: &str) -> String {
    let l = line.trim();
    match kind {
        "clang" => {
            // "clang version 17.0.6 (...)" -> keep up to version token(s)
            if let Some(pos) = l.find("clang version") {
                let rest = &l[pos..];
                let short = rest.split('(').next().unwrap_or(rest).trim();
                return short.to_string();
            }
            l.to_string()
        }
        "GCC" => {
            // Common: "GCC: (Ubuntu 13.2.0-23ubuntu4) 13.2.0"
            // or "GCC: (GNU) 13.2.0"
            if let Some(pos) = l.find("GCC:") {
                let rest = l[pos + 4..].trim();
                // Prefer the trailing version-like token if present.
                if let Some(ver) = rest.split_whitespace().next_back() {
                    if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                        return format!("GCC {ver}");
                    }
                }
                if !rest.is_empty() {
                    return format!("GCC {rest}");
                }
                return "GCC".to_string();
            }
            if l.contains("GNU C") {
                return l.split('(').next().unwrap_or(l).trim().to_string();
            }
            l.to_string()
        }
        "rustc" => {
            if let Some(pos) = l.find("rustc") {
                let rest = &l[pos..];
                let short = rest.split('(').next().unwrap_or(rest).trim();
                return short.to_string();
            }
            l.to_string()
        }
        "GNU AS" => {
            if let Some(pos) = l.find("GNU AS") {
                let rest = &l[pos..];
                let short = rest
                    .split(',')
                    .next()
                    .unwrap_or(rest)
                    .split('(')
                    .next()
                    .unwrap_or(rest)
                    .trim();
                return short.to_string();
            }
            "GNU AS".to_string()
        }
        _ => l.to_string(),
    }
}

fn calling_convention_for_elf(isa: &str, is64: bool) -> &'static str {
    match isa {
        "x86_64" => "System V AMD64 ABI",
        "i386" => "cdecl (i386 SysV)",
        "aarch64" | "aarch64be" => "AAPCS64",
        "aarch32" | "aarch32be" => "AAPCS",
        "mips" | "mipsbe" | "mips16" | "mips16be" | "micromips" | "micromipsbe" => {
            if is64 {
                "MIPS n64/n32 (heuristic)"
            } else {
                "MIPS o32"
            }
        }
        "ppc32" | "ppc32le" => "System V PPC32",
        "ppc64" | "ppc64le" => "System V PPC64",
        "rv64" | "rv32" => "System V RISC-V psABI",
        "s390x" => "System V s390x",
        _ => "unknown",
    }
}
