//! Compiler detection: Rich header, banner strings and shared signatures.

use super::headers::rd32;
use crate::model::Database;

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// One decoded Rich-header entry: a `@comp.id` product/build pair and
/// the number of objects built with that tool.
struct RichEntry {
    product: u16,
    build: u16,
    count: u32,
}

/// Parse the Microsoft Rich header between the DOS header/stub and the
/// PE header (`bytes[0x40..e_lfanew]`; pefile `parse_rich_header`,
/// <https://www.ntcore.com/files/richsign.htm>): on disk it is
/// `DanS ^ key`, three key dwords (decoded zeroes), `(compid ^ key,
/// count ^ key)` pairs, then the plain `Rich` signature followed by the
/// key dword. The pair walk stops at a first dword equal to the plain
/// `Rich` signature (pefile's termination), so entries end there.
/// At most 4096 entries are returned.
fn parse_rich_header(bytes: &[u8]) -> Vec<RichEntry> {
    let Some(pe) = rd32(bytes, 0x3c).map(|v| v as usize) else {
        return Vec::new();
    };
    if pe <= 0x40 {
        return Vec::new();
    }
    let region_end = pe.min(bytes.len());
    let mut rich_search = 0x40;
    while rich_search < region_end {
        let Some(rel) = find_bytes(&bytes[rich_search..region_end], b"Rich") else {
            break;
        };
        let rich_off = rich_search + rel;
        rich_search = rich_off + 4;
        if rich_off + 8 > region_end {
            continue;
        }
        let Some(key) = rd32(bytes, rich_off + 4) else {
            continue;
        };
        let dans = (0x536e_6144u32 ^ key).to_le_bytes();
        let mut dans_search = 0x40;
        while dans_search < rich_off {
            let Some(rel) = find_bytes(&bytes[dans_search..rich_off], &dans) else {
                break;
            };
            let dans_off = dans_search + rel;
            dans_search = dans_off + 4;
            if dans_off + 16 > rich_off || (rich_off - dans_off) % 8 != 0 {
                continue;
            }
            // The three dwords after `DanS` decode to zeroes.
            if [4, 8, 12]
                .iter()
                .any(|&o| rd32(bytes, dans_off + o) != Some(key))
            {
                continue;
            }
            let mut entries = Vec::new();
            let mut off = dans_off + 16;
            while off + 8 <= rich_off && entries.len() < 4096 {
                let (Some(raw_id), Some(raw_count)) = (rd32(bytes, off), rd32(bytes, off + 4))
                else {
                    break;
                };
                if raw_id == 0x6863_6952 {
                    break;
                }
                let compid = raw_id ^ key;
                entries.push(RichEntry {
                    product: (compid >> 16) as u16,
                    build: (compid & 0xffff) as u16,
                    count: raw_count ^ key,
                });
                off += 8;
            }
            if !entries.is_empty() {
                return entries;
            }
        }
    }
    Vec::new()
}

/// Name for a Rich compiler product (`Utc*` C/C++ entries), from the
/// verified subset in System Informer's `exprodid.h` and RetDec's
/// `RichHeader.cpp` product/build tables. Products 0x00fd and up are
/// the VS2015+ toolset (1400/1900), told apart by build number.
fn rich_compiler_name(product: u16, build: u16) -> Option<String> {
    if product >= 0x00fd {
        return Some(
            match build {
                0..26304 => "Microsoft Visual Studio 2015",
                26304..28329 => "Microsoft Visual Studio 2017",
                _ => "Microsoft Visual Studio 2019+",
            }
            .to_string(),
        );
    }
    let name = match product {
        0x0008 => "Microsoft Visual C++ 5.0",
        0x000a | 0x000b => "Microsoft Visual C++ 6.0",
        0x001c | 0x001d => "Microsoft Visual C++ 2002",
        0x004c | 0x004d | 0x005f | 0x0060 => "Microsoft Visual C++ 2003",
        0x006d | 0x006e => "Microsoft Visual Studio 2005",
        0x0083 | 0x0084 => "Microsoft Visual Studio 2008",
        0x00aa | 0x00ab => "Microsoft Visual Studio 2010",
        0x00bc | 0x00bd => "Microsoft Visual Studio 2010 SP1",
        0x00ce | 0x00cf => "Microsoft Visual Studio 2012",
        0x00e0 | 0x00e1 | 0x00f2 | 0x00f3 => "Microsoft Visual Studio 2013",
        _ => return None,
    };
    Some(name.to_string())
}

fn rich_is_compiler_product(product: u16) -> bool {
    matches!(
        product,
        0x0008
            | 0x000a
            | 0x000b
            | 0x001c
            | 0x001d
            | 0x004c
            | 0x004d
            | 0x005f
            | 0x0060
            | 0x006d
            | 0x006e
            | 0x0083
            | 0x0084
            | 0x00aa
            | 0x00ab
            | 0x00bc
            | 0x00bd
            | 0x00ce
            | 0x00cf
            | 0x00e0
            | 0x00e1
            | 0x00f2
            | 0x00f3
            | 0x0104
            | 0x0105
    )
}

/// The Rich entry that best names the compiler: the most-used known
/// compiler product, else the most-used VS2015+ toolset product, else
/// the most-used entry overall with a `Rich product ...` fallback name.
/// Returns (name, build, count).
fn rich_compiler(entries: &[RichEntry]) -> Option<(String, u16, u32)> {
    let pick = |pred: &dyn Fn(&RichEntry) -> bool| {
        let mut best: Option<&RichEntry> = None;
        for entry in entries.iter().filter(|e| pred(e)) {
            if best.is_none_or(|b| entry.count > b.count) {
                best = Some(entry);
            }
        }
        best
    };
    let entry = pick(&|e| rich_is_compiler_product(e.product))
        .or_else(|| pick(&|e| e.product >= 0x00fd))
        .or_else(|| pick(&|_| true))?;
    let name = rich_compiler_name(entry.product, entry.build)
        .unwrap_or_else(|| format!("Rich product 0x{:04X} build {}", entry.product, entry.build));
    Some((name, entry.build, entry.count))
}

pub(super) fn detect_pe_compiler(db: &mut Database, bytes: &[u8]) {
    // Collect small printable strings from likely sections/areas.
    let mut hay = String::new();
    // Scan whole file but cap to avoid huge allocations; PE headers/rdata/.comment are enough.
    let limit = bytes.len().min(2 * 1024 * 1024);
    // Extract ASCII-ish runs.
    let mut cur = Vec::new();
    for &b in &bytes[..limit] {
        if b >= 0x20 && b <= 0x7e {
            cur.push(b);
            if cur.len() > 256 {
                // keep as string
                if let Ok(s) = std::str::from_utf8(&cur) {
                    hay.push_str(s);
                    hay.push('\n');
                }
                cur.clear();
            }
        } else {
            if cur.len() >= 4 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    hay.push_str(s);
                    hay.push('\n');
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        if let Ok(s) = std::str::from_utf8(&cur) {
            hay.push_str(s);
            hay.push('\n');
        }
    }

    // Rich header: decoded entries name the compiler below, after the
    // string detections have had their say.
    let rich_entries = parse_rich_header(bytes);
    let rich = rich_compiler(&rich_entries);

    let lower = hay.to_lowercase();
    // Compiler detection.
    let compiler = if lower.contains("metrowerks")
        || lower.contains("codewarrior")
        || lower.contains("codewarrior for")
        || lower.contains("mwms")
        || lower.contains("__cw")
        || lower.contains("__mwgl")
        || lower.contains("mwld")
    {
        Some("Metrowerks CodeWarrior".to_string())
    } else if hay.contains("clang version") {
        // pick line
        hay.lines().find(|l| l.contains("clang version")).map(|l| {
            let l = l.trim();
            l.split('(').next().unwrap_or(l).trim().to_string()
        })
    } else if lower.contains("rustc") {
        hay.lines()
            .find(|l| l.to_lowercase().contains("rustc"))
            .map(|l| l.trim().to_string())
    } else if hay.contains("GCC:") || lower.contains("mingw") || lower.contains("gnu c") {
        if let Some(line) = hay.lines().find(|l| l.contains("GCC:")) {
            let rest = line.split("GCC:").nth(1).unwrap_or("").trim();
            let ver = rest.split_whitespace().next_back().unwrap_or("");
            if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                Some(format!("GCC {ver}"))
            } else if !rest.is_empty() {
                Some(format!("GCC {rest}"))
            } else {
                Some("GCC (MinGW)".to_string())
            }
        } else {
            Some("GCC/MinGW".to_string())
        }
    } else if lower.contains("microsoft") || lower.contains("msvc") {
        // Try to capture a useful marker.
        if let Some(line) = hay.lines().find(|l| {
            let ll = l.to_lowercase();
            ll.contains("microsoft (r) c/c++") || ll.contains("microsoft (r) optimizing compiler")
        }) {
            Some(line.trim().to_string())
        } else {
            Some("MSVC".to_string())
        }
    } else {
        None
    };
    db.compiler = compiler;

    // A decoded Rich version/build beats a bare "MSVC" word match but
    // not an explicit banner/version string; either way it is reported.
    if let Some((rich_name, rich_build, rich_count)) = &rich {
        if matches!(db.compiler.as_deref(), None | Some("MSVC")) {
            db.compiler = Some(rich_name.clone());
        }
        db.load_messages.push(format!(
            "[PE] Rich: {rich_name} build {rich_build} ({rich_count} objects)"
        ));
    }

    // Weak whole-binary string signatures: only when neither the
    // banner strings above nor the Rich header named a compiler.
    if db.compiler.is_none() {
        let texts: Vec<String> = hay
            .lines()
            .filter(|l| l.len() >= 6)
            .map(|l| l.to_string())
            .collect();
        if let Some(sig) = crate::formats::compiler_from_string_signatures(&texts) {
            db.load_messages
                .push(format!("[PE] compiler from string signature: {sig}"));
            db.compiler = Some(sig);
        }
    }

    // Shared assembler pass. `-masm=att`/`-masm=intel` (GCC's syntax
    // flag for GNU AS) is excluded by the `-` guard in the shared banner
    // matcher, so it never reads as Microsoft's MASM.
    let banners: Vec<String> = hay.lines().map(|l| l.to_string()).collect();
    let sections: Vec<String> = db
        .segments
        .iter()
        .map(|s| s.name.as_str().to_string())
        .collect();
    let rich_products: Vec<u16> = rich_entries.iter().map(|e| e.product).collect();
    let msvc_link = db
        .compiler
        .as_deref()
        .is_some_and(|c| c.to_lowercase().contains("microsoft") || c.contains("MSVC"));
    db.assembler = crate::formats::assembler::identify_assembler(
        &crate::formats::assembler::AssemblerEvidence {
            banners: &banners,
            sections: &sections,
            rich_products: &rich_products,
            compiler: db.compiler.as_deref(),
            isa: &db.isa,
            msvc_link,
        },
    );
}
