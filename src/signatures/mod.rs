//! Library-function identification (LibMatch-style, FLIRT-compatible
//! format / Ghidra FunctionID): byte-pattern signatures with wildcards
//! matched at function starts.

pub mod libmatch;
pub mod prototypes;
pub mod sigbin;
pub mod sigclient;
pub mod sigserver;

/// Compatibility alias for the former FLIRT-style module name.
pub use libmatch as flirt;

use std::path::{Path, PathBuf};

use crate::model::Database;

/// Cap on one `.sig` file loaded from disk by the `apply_sigbin_*`
/// discovery functions below.
const MAX_SIG_BYTES: u64 = 64 * 1024 * 1024;

/// Convert one parsed binary `.sig` pattern to `libmatch` signatures: one
/// per unique name (primary first, then aliases, exact duplicates
/// dropped), module = the header's library name. Language and calling
/// convention are inferred from the symbol spelling where possible
/// (`lang_for_name` / `conv_for_name`); the binary format itself carries
/// neither. Mask `0xFF` positions become wildcards, the rest literal
/// bytes. The binary record's CRC16 window, function length, tail bytes
/// and references are dropped, as `LibMatchSignature` has no fields for
/// them (see the `sigbin` module docs).
pub fn sigpattern_to_libmatch(
    file: &sigbin::SigFile,
    p: &sigbin::SigPattern,
) -> Vec<libmatch::LibMatchSignature> {
    let mut seen = std::collections::HashSet::new();
    std::iter::once(&p.name)
        .chain(&p.aliases)
        .filter(|name| seen.insert((*name).clone()))
        .map(|name| libmatch::LibMatchSignature {
            name: name.clone(),
            module: file.header.library_name.clone(),
            prototype: None,
            header: None,
            lang: libmatch::lang_for_name(name),
            calling_convention: libmatch::conv_for_name(name),
            pattern: p
                .bytes
                .iter()
                .zip(&p.mask)
                .map(|(b, m)| {
                    if *m == 0xFF {
                        libmatch::PatByte::Wild
                    } else {
                        libmatch::PatByte::Byte(*b)
                    }
                })
                .collect(),
        })
        .collect()
}

/// Convert every pattern of a parsed binary `.sig` file (see
/// [`sigpattern_to_libmatch`]).
pub fn to_libmatch_signatures(file: &sigbin::SigFile) -> Vec<libmatch::LibMatchSignature> {
    file.patterns
        .iter()
        .flat_map(|p| sigpattern_to_libmatch(file, p))
        .collect()
}

/// Compatibility aliases for the former FLIRT-style function names.
pub use sigpattern_to_libmatch as sigpattern_to_flirt;
pub use to_libmatch_signatures as to_flirt_signatures;

/// IDA FLIRT processor id (`SigHeader::arch`) to a coarse ISA family.
/// The field is a numeric processor id, not a string; ids follow the
/// public FLIRT/rizin/angr tables (0 = x86/x86-64, 12 = MIPS, 13 =
/// ARM/ARM64, 15 = PowerPC, 72 = RISC-V, ...).
fn flirt_arch_name(arch: u8) -> &'static str {
    match arch {
        0 => "x86",
        7 => "68k",
        8 => "Java",
        12 => "MIPS",
        13 => "ARM",
        15 => "PowerPC",
        18 => "SuperH",
        19 => ".NET",
        20 => "AVR",
        23 => "SPARC",
        31 => "IA64",
        58 => "MSP430",
        60 => "Dalvik",
        72 => "RISC-V",
        75 => "WebAssembly",
        _ => "unknown",
    }
}

fn flirt_arch_family(arch: u8) -> Option<&'static str> {
    Some(match arch {
        0 => "x86",
        7 => "68k",
        8 => "java",
        12 => "mips",
        13 => "arm",
        15 => "ppc",
        18 => "sh",
        19 => "dotnet",
        20 => "avr",
        23 => "sparc",
        31 => "ia64",
        58 => "msp430",
        60 => "dalvik",
        72 => "riscv",
        75 => "wasm",
        _ => return None,
    })
}

fn db_isa_family(isa: &str) -> Option<&'static str> {
    Some(match isa {
        "x86_64" | "i386" | "x86" | "x86_32" => "x86",
        "aarch64" | "aarch64be" | "aarch32" | "aarch32be" | "arm" | "arm64" | "thumb" => "arm",
        "mips" | "mipsbe" | "mips16" | "mips16be" | "micromips" | "micromipsbe" | "mips64" => {
            "mips"
        }
        "ppc32" | "ppc32le" | "ppc64" | "ppc64le" | "ppc" => "ppc",
        "rv32" | "rv64" | "riscv32" | "riscv64" => "riscv",
        "sh4" | "sh" => "sh",
        "sparc" | "sparc64" => "sparc",
        "ia64" | "itanium" => "ia64",
        "avr8" | "avr" => "avr",
        "msp430" => "msp430",
        "wasm" | "wasm32" | "wasm64" => "wasm",
        _ => return None,
    })
}

fn sigbin_arch_mismatch(db: &Database, header: &sigbin::SigHeader) -> Option<String> {
    let db_family = db_isa_family(&db.isa)?;
    let Some(arch_family) = flirt_arch_family(header.arch) else {
        return Some(format!(
            "FLIRT arch id {} ({}) is not recognised for binary ISA {}",
            header.arch,
            flirt_arch_name(header.arch),
            db.isa
        ));
    };
    if arch_family != db_family {
        return Some(format!(
            "FLIRT arch {} (id {}) does not match binary ISA {}",
            flirt_arch_name(header.arch),
            header.arch,
            db.isa
        ));
    }
    None
}

/// Parse `bytes` (a binary `.sig`, compressed or not, inflated with
/// `inflate` when the header says so), convert to `libmatch` signatures
/// and apply them to `db`. Returns the `libmatch::apply` log lines; a
/// parse, inflate or architecture-mismatch failure is returned as a
/// single diagnostic line instead of an error, so a load path can
/// surface it and carry on.
pub fn apply_sigbin_with<F>(db: &mut Database, bytes: &[u8], inflate: F) -> Vec<String>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    match sigbin::parse_compressed(bytes, inflate) {
        Ok(file) => {
            if let Some(why) = sigbin_arch_mismatch(db, &file.header) {
                return vec![format!("[LibMatch] binary .sig not applied: {why}")];
            }
            libmatch::apply(db, &to_libmatch_signatures(&file))
        }
        Err(e) => vec![format!("[LibMatch] binary .sig not applied: {e}")],
    }
}

/// [`apply_sigbin_with`] using the crate inflater for compressed
/// bodies.
pub fn apply_sigbin(db: &mut Database, bytes: &[u8]) -> Vec<String> {
    apply_sigbin_with(db, bytes, crate::formats::inflate::inflate_zlib)
}

/// Apply every `*.sig` file in `dir`, in name order. A missing `dir`
/// or one without `.sig` files yields no messages; a file that is
/// unreadable, oversized or unparsable yields one diagnostic naming
/// it and the remaining files are still applied.
pub fn apply_sigbin_dir(db: &mut Database, dir: &Path) -> Vec<String> {
    let mut msgs = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return msgs;
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("sig"))
                && p.is_file()
        })
        .collect();
    paths.sort();
    for path in &paths {
        msgs.extend(apply_sigbin_path(db, path));
    }
    msgs
}

/// Locate binary `.sig` files and apply them to `db`, returning the
/// combined log lines. Discovery, in order:
///
/// 1. `$DC_SIG_PATH`: a `std::env::split_paths` list whose entries
///    are `.sig` files or directories of `*.sig` files
///    ([`apply_sigbin_dir`]).
/// 2. `<directory of db.path>/signatures/*.sig`, when `db.path` is
///    known.
///
/// An entry reachable from both sources is applied once. With
/// neither source yielding files the result is empty, so wiring
/// this into a load path changes nothing by default.
pub fn apply_sigbin_files(db: &mut Database) -> Vec<String> {
    let mut msgs = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    if let Some(list) = std::env::var_os("DC_SIG_PATH").filter(|v| !v.is_empty()) {
        for entry in std::env::split_paths(&list) {
            msgs.extend(apply_sigbin_entry(db, &entry, &mut seen));
        }
    }
    if let Some(dir) = db.path.as_deref().and_then(|p| p.parent()) {
        msgs.extend(apply_sigbin_entry(db, &dir.join("signatures"), &mut seen));
    }
    msgs
}

fn apply_sigbin_entry(db: &mut Database, entry: &Path, seen: &mut Vec<PathBuf>) -> Vec<String> {
    let key = std::fs::canonicalize(entry).unwrap_or_else(|_| entry.to_path_buf());
    if seen.contains(&key) {
        return Vec::new();
    }
    seen.push(key);
    if entry.is_file() {
        apply_sigbin_path(db, entry)
    } else {
        apply_sigbin_dir(db, entry)
    }
}

fn apply_sigbin_path(db: &mut Database, path: &Path) -> Vec<String> {
    let not_applied = |why: String| {
        vec![format!(
            "[LibMatch] {}: binary .sig not applied: {why}",
            path.display()
        )]
    };
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size > MAX_SIG_BYTES {
        return not_applied(format!("{size} bytes exceeds {MAX_SIG_BYTES} byte cap"));
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => return not_applied(e.to_string()),
    };
    if bytes.len() as u64 > MAX_SIG_BYTES {
        return not_applied(format!(
            "{} bytes exceeds {MAX_SIG_BYTES} byte cap",
            bytes.len()
        ));
    }
    match sigbin::parse_compressed(&bytes, crate::formats::inflate::inflate_zlib) {
        Ok(file) => {
            if let Some(why) = sigbin_arch_mismatch(db, &file.header) {
                return not_applied(why);
            }
            libmatch::apply(db, &to_libmatch_signatures(&file))
        }
        Err(e) => not_applied(e.to_string()),
    }
}
