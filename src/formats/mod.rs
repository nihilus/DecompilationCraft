//! File-format loaders behind one trait (Ghidra's FileFormats feature,
//! IDA's loader modules): each loader recognises its magic, builds a
//! `Database` of segments/functions/instructions, and the shared
//! `finalize` pipeline annotates the listing, discovers called functions,
//! applies DWARF/PDB symbols and LibMatch signatures, then decompiles with
//! the Hex-Rays style backend.

pub mod amiga;
pub mod aout;
pub mod apk;
pub mod archive;
pub mod assembler;
pub mod bitcode;
pub mod bout;
pub mod coff;
pub mod com;
pub mod dex;
pub mod dotnet;
pub mod elf;
pub mod gb;
pub use crate::databases::{ghidra_db, ida_db};
pub mod go_pclntab;
pub mod ihex;
pub mod inflate;
pub mod java;
pub mod lx;
pub mod macho;
pub mod ne;
pub mod nes;
pub mod omf;
pub mod pe;
pub mod pef;
pub mod raw;
pub mod sfx;
pub mod som;
pub mod srec;
pub mod te;
pub mod tekhex;
pub mod tp_exe;
pub mod tpu;
pub mod vb;
pub mod vxd;
pub mod wasm;
pub mod xcoff;
pub mod zip;

use crate::model::{
    DataString, Database, Function, InstrKind, MAX_SCAN_PASCAL_LEN, MIN_SCAN_PASCAL_LEN, Segment,
    StringKind, decode_ansi_bytes, decode_utf16le, plausible_codepage,
};
use std::collections::HashSet;
use std::path::PathBuf;

pub trait BinaryFormat: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn detect(&self, bytes: &[u8]) -> bool;
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String>;
    /// Load honouring a forced ISA id (`load_with`'s `--isa`): the
    /// default ignores it (the caller re-sweeps with `force_isa`);
    /// loaders for multi-ISA containers override it to select the
    /// slice matching the forced ISA.
    fn load_with_isa(
        &self,
        bytes: &[u8],
        path: Option<PathBuf>,
        isa: Option<&str>,
    ) -> Result<Database, String> {
        let _ = isa;
        self.load(bytes, path)
    }
}

/// Loader registry, in preference order. Raw is the fallback (`detect`
/// last via `load`).
pub fn loaders() -> Vec<Box<dyn BinaryFormat>> {
    vec![
        Box::new(archive::ArchiveLoader),
        Box::new(elf::ElfLoader),
        Box::new(vb::VbLoader),
        Box::new(dotnet::DotNetLoader),
        // TPU ("TPU6"/"TPU9"/"TPUQ") and TP EXE (MZ + TP entry chain /
        // Borland RTL banner) before NE/PE/LE/LX: TP EXE detect() rejects
        // foreign e_lfanew containers, so registering first avoids any overlap.
        Box::new(tpu::TpuLoader),
        Box::new(tp_exe::TpExeLoader),
        Box::new(ne::NeLoader),
        // VxD before Lx/Pe: MZ+LE/LX carrying VxD fields; generic LE/LX falls through to Lx.
        Box::new(vxd::VxdLoader),
        Box::new(lx::LxLoader),
        Box::new(pe::PeLoader),
        Box::new(te::TeLoader),
        Box::new(macho::MachoLoader),
        Box::new(coff::EcoffLoader),
        Box::new(aout::AoutLoader),
        Box::new(bout::BoutLoader),
        Box::new(coff::CoffLoader),
        Box::new(omf::OmfLoader),
        Box::new(pef::PefLoader),
        Box::new(som::SomLoader),
        Box::new(dex::DexLoader),
        // APK before Java: Java's ZIP heuristic also matches any ZIP that
        // happens to contain a `.class` byte sequence.
        Box::new(apk::ApkLoader),
        Box::new(java::JavaClassLoader),
        Box::new(ida_db::IdaDbLoader),
        Box::new(ghidra_db::GhidraDbLoader),
        Box::new(bitcode::BitcodeLoader),
        Box::new(wasm::WasmLoader),
        Box::new(xcoff::Xcoff32Loader),
        Box::new(xcoff::Xcoff64Loader),
        Box::new(ihex::IhexLoader),
        Box::new(srec::SrecLoader),
        Box::new(tekhex::TekhexLoader),
        Box::new(amiga::AmigaLoader),
        Box::new(gb::GbLoader),
        Box::new(nes::InesLoader),
        Box::new(raw::RawLoader),
    ]
}

pub fn load(bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
    load_inner(bytes, path, None, None, 0)
}

/// Like [`load`], but a forced format id tries that registry loader
/// directly (no magic detection, UPX unwrap or extension dispatch)
/// and a forced ISA id overrides the loader-detected ISA: every
/// function's instructions are re-swept from its bytes with the
/// forced decoder before `finalize` annotates, discovers and
/// decompiles, so listing and pseudocode match the override.
/// Unknown ids are errors naming the known ones.
pub fn load_with(
    bytes: &[u8],
    path: Option<PathBuf>,
    isa: Option<&str>,
    format: Option<&str>,
) -> Result<Database, String> {
    load_inner(bytes, path, isa, format, 0)
}

/// Format ids accepted by `load_with`'s format override: the loader
/// registry plus `com` (dispatched by extension in `load_inner`, so
/// it is not in `loaders()`).
pub fn format_ids() -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = loaders().iter().map(|l| l.id()).collect();
    ids.push("com");
    ids
}

fn unknown_isa_error(isa_id: &str) -> String {
    format!(
        "unknown ISA id '{isa_id}' (known: {})",
        crate::isa::names()
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Override `db`'s ISA: re-sweep every function's bytes (its segment
/// span, or its current instruction bytes when it has no segment)
/// with the forced decoder. Call before `finalize`, whose discover
/// and decompile steps then see only forced instructions.
fn force_isa(db: &mut Database, isa_id: &str) -> Result<(), String> {
    let decoder = crate::isa::by_id(isa_id).ok_or_else(|| unknown_isa_error(isa_id))?;
    db.isa = isa_id.to_string();
    db.arch = decoder.name().to_string();
    let spans: Vec<Vec<u8>> = db
        .functions
        .iter()
        .map(|f| {
            let span = f.end.saturating_sub(f.addr) as usize;
            let bytes = if span > 0 {
                db.bytes_at(f.addr, span)
            } else {
                Vec::new()
            };
            if bytes.is_empty() {
                f.instructions
                    .iter()
                    .flat_map(|i| i.bytes.iter().copied())
                    .collect()
            } else {
                bytes
            }
        })
        .collect();
    for (func, bytes) in db.functions.iter_mut().zip(&spans) {
        if bytes.is_empty() {
            continue;
        }
        let instructions = decoder.sweep(bytes, func.addr);
        if instructions.is_empty() {
            continue;
        }
        if let Some(last) = instructions.last() {
            func.end = last.addr + last.bytes.len() as u64;
        }
        func.instructions = instructions;
    }
    db.load_messages.push(format!(
        "[override] ISA forced to {isa_id} ({})",
        decoder.name()
    ));
    Ok(())
}

fn load_forced_format(
    bytes: &[u8],
    path: Option<PathBuf>,
    format_id: &str,
    isa: Option<&str>,
) -> Result<Database, String> {
    let mut db = if format_id == "com" {
        com::ComLoader.load(bytes, path)?
    } else if let Some(loader) = loaders().into_iter().find(|l| l.id() == format_id) {
        loader.load_with_isa(bytes, path, isa)?
    } else {
        return Err(format!(
            "unknown format id '{format_id}' (known: {})",
            format_ids().join(", ")
        ));
    };
    if let Some(isa) = isa {
        force_isa(&mut db, isa)?;
    }
    finalize(&mut db);
    Ok(db)
}

/// `sfx_depth` bounds recursive recovery of an embedded SFX binary.
fn load_inner(
    bytes: &[u8],
    path: Option<PathBuf>,
    isa: Option<&str>,
    format: Option<&str>,
    sfx_depth: usize,
) -> Result<Database, String> {
    if let Some(isa) = isa
        && crate::isa::by_id(isa).is_none()
    {
        return Err(unknown_isa_error(isa));
    }
    if let Some(format) = format {
        let format_id = format.to_ascii_lowercase();
        return load_forced_format(bytes, path, &format_id, isa);
    }
    if path
        .as_deref()
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("com"))
        .unwrap_or(false)
    {
        let mut db = com::ComLoader.load(bytes, path)?;
        if let Some(isa) = isa {
            force_isa(&mut db, isa)?;
        }
        finalize(&mut db);
        return Ok(db);
    }
    if apk::is_apk_path(path.as_deref()) {
        let mut db = apk::ApkLoader.load(bytes, path)?;
        if let Some(isa) = isa {
            force_isa(&mut db, isa)?;
        }
        finalize(&mut db);
        return Ok(db);
    }
    if let Some(db) = load_vb_source(bytes, path.as_deref())? {
        let mut db = db;
        if let Some(isa) = isa {
            force_isa(&mut db, isa)?;
        }
        return Ok(db);
    }
    if java::is_java_source_path(path.as_deref()) {
        let mut db = java::load_java_source(bytes, path)?;
        if let Some(isa) = isa {
            force_isa(&mut db, isa)?;
        }
        finalize(&mut db);
        return Ok(db);
    }
    // WinZip/PKWARE SFX: MZ/PE stub with an appended ZIP archive.
    // Detected on the original bytes before unpackers so an SFX stub's
    // overlay is never transformed away; normal PEs without an EOCD
    // take the exact same path as before.
    let (sfx, sfx_members) = if sfx_depth < sfx::MAX_SFX_DEPTH {
        match sfx::detect_sfx(bytes) {
            Some(info) => {
                let members = sfx::extract_payloads(bytes);
                (Some(info), Some(members))
            }
            None => (None, None),
        }
    } else {
        (None, None)
    };
    let upx = crate::unpackers::upx::detect(bytes);
    let launch4j = crate::unpackers::launch4j::detect(bytes);
    let mut actual = bytes.to_vec();
    let mut messages: Vec<String> = Vec::new();
    if let Some(info) = &sfx {
        messages.push(format!(
            "[SFX] WinZip/PKWARE archive detected ({} entries, {})",
            info.entries,
            info.methods_label()
        ));
        if let Some(members) = &sfx_members {
            messages.extend(sfx::extraction_messages(members));
        }
    }
    if let Some(info) = &launch4j {
        messages.push(format!(
            "[launch4j] Launch4j wrapper detected (JAR at 0x{:x}, {} bytes, main class {})",
            info.jar_offset,
            info.jar_size,
            info.manifest_main_class.as_deref().unwrap_or("unknown")
        ));
    }
    let mut unpacked_ok = false;
    if upx.packed {
        match crate::unpackers::upx::try_unpack(bytes, path.as_deref()) {
            Ok(unpacked) => {
                messages.push(format!(
                    "[UPX] packed image unpacked ({} -> {} bytes)",
                    bytes.len(),
                    unpacked.len()
                ));
                actual = unpacked;
                unpacked_ok = true;
            }
            Err(e) => {
                messages.push(format!("[UPX] packed image detected but not unpacked: {e}"));
            }
        }
    }
    if !unpacked_ok {
        if let Some(kind) = crate::unpackers::deflate::detect(&actual, path.as_deref()) {
            match crate::unpackers::deflate::try_unpack(&actual, path.as_deref()) {
                Ok(unpacked) => {
                    messages.push(format!(
                        "[deflate] {} payload unpacked ({} -> {} bytes)",
                        kind.label(),
                        actual.len(),
                        unpacked.len()
                    ));
                    actual = unpacked;
                    unpacked_ok = true;
                }
                Err(e) => messages.push(format!(
                    "[deflate] {} payload detected but not unpacked: {e}",
                    kind.label()
                )),
            }
        } else if crate::unpackers::lz4::detect(&actual) {
            match crate::unpackers::lz4::try_unpack(&actual) {
                Ok(unpacked) => {
                    messages.push(format!(
                        "[lz4] frame unpacked ({} -> {} bytes)",
                        actual.len(),
                        unpacked.len()
                    ));
                    actual = unpacked;
                    unpacked_ok = true;
                }
                Err(e) => messages.push(format!("[lz4] frame detected but not unpacked: {e}")),
            }
        }
    }
    let bytes = actual.as_slice();
    if !unpacked_ok && let Some(info) = crate::unpackers::packers::detect(bytes) {
        messages.push(format!(
            "[packer] {} detected ({}) — signature only, not unpacked natively",
            info.name, info.detail
        ));
    }
    let unpack_msg = (!messages.is_empty()).then(|| messages.join("; "));
    for loader in loaders() {
        if loader.detect(bytes) {
            let mut db = loader.load_with_isa(bytes, path.clone(), isa)?;
            // If the outer PE is only an extraction stub (no exports or
            // meaningful entry functions), load the embedded PE/ELF
            // payload instead. The archive stays visible via [SFX] notes.
            if sfx.is_some()
                && sfx_depth < sfx::MAX_SFX_DEPTH
                && sfx::is_sfx_stub(&db)
                && let Some(payload) = sfx_members.as_deref().and_then(sfx::embedded_binary)
            {
                match load_inner(&payload.data, path, isa, None, sfx_depth + 1) {
                    Ok(mut inner) => {
                        if let Some(m) = unpack_msg {
                            inner.load_messages.insert(0, m);
                        }
                        return Ok(inner);
                    }
                    Err(e) => db.load_messages.push(format!(
                        "[SFX] embedded {} failed to load: {e}",
                        payload.name
                    )),
                }
            }
            if let Some(m) = unpack_msg {
                db.load_messages.insert(0, m);
            }
            if let Some(isa) = isa {
                force_isa(&mut db, isa)?;
            }
            finalize(&mut db);
            return Ok(db);
        }
    }
    let mut db = raw::RawLoader.load(bytes, path)?;
    if let Some(m) = unpack_msg {
        db.load_messages.insert(0, m);
    }
    if let Some(isa) = isa {
        force_isa(&mut db, isa)?;
    }
    finalize(&mut db);
    Ok(db)
}

fn load_vb_source(
    bytes: &[u8],
    path: Option<&std::path::Path>,
) -> Result<Option<Database>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(ext.as_str(), "vbp" | "bas" | "frm" | "cls") {
        return Ok(None);
    }
    let title = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("source");
    let mut db = Database::new(title, "VB6 Source");
    db.path = Some(path.to_path_buf());
    db.format = "demo".to_string(); // preserve prebuilt pseudo
    db.isa = "vb_pcode".to_string();
    let text = String::from_utf8_lossy(bytes);
    let mut pseudo = Vec::new();
    for (i, line) in text.lines().enumerate() {
        pseudo.push(crate::model::PseudoLine::new(
            0,
            line.to_string(),
            Some(i as u64 + 1),
        ));
    }
    if pseudo.is_empty() {
        pseudo.push(crate::model::PseudoLine::new(0, "' (empty source)", None));
    }
    let name = "source".to_string();
    db.functions.push(Function {
        addr: 0,
        end: pseudo.len() as u64,
        name,
        instructions: Vec::new(),
        pseudo,
        prototype: format!("' VB source: {}", title),
        debug_locals: Vec::new(),
        library: None,
    });
    db.load_messages.push(format!(
        "[VB] loaded VB source file as text ({} bytes).",
        bytes.len()
    ));
    Ok(Some(db))
}

/// Annotate, discover, apply symbols+LibMatch, decompile. Used by every
/// loader so a new format only has to fill the model honestly.
pub fn finalize(db: &mut Database) {
    let timing = std::env::var_os("DC_TIMING").is_some();
    let t0 = std::time::Instant::now();
    let mut mark = |label: &str, t0: &std::time::Instant, last: &mut std::time::Instant| {
        if timing {
            eprintln!(
                "[timing] {label}: {}ms (total {}ms)",
                last.elapsed().as_millis(),
                t0.elapsed().as_millis()
            );
        }
        *last = std::time::Instant::now();
    };
    let mut last = std::time::Instant::now();
    let mut go_version: Option<String> = None;
    // Go pclntab recovery, before discover()/symbols::apply() mint
    // sub_* names for a stripped Go binary (see go_pclntab).
    if db.functions.iter().all(|f| f.name.starts_with("sub_")) {
        let is64 = matches!(
            db.isa.as_str(),
            "x86_64"
                | "aarch64"
                | "aarch64be"
                | "ppc64"
                | "ppc64le"
                | "mips64"
                | "mips64le"
                | "s390x"
                | "riscv64"
                | "rv64"
                | "loong64"
                | "loongarch64"
                | "sparc64"
        ) || db.isa.ends_with("64");
        let found = db.segments.iter().enumerate().find_map(|(idx, seg)| {
            go_pclntab::find_pclntab_offset(&seg.data, is64)
                .map(|(off, funcs)| (idx, off, seg.name.clone(), seg.addr, funcs))
        });
        if let Some((seg_idx, off, seg_name, seg_addr, funcs)) = found {
            let isa = crate::isa::for_database(db);
            let exec_ranges: Vec<(u64, u64)> = db
                .segments
                .iter()
                .filter(|s| s.executable)
                .map(|s| (s.addr, s.end()))
                .collect();
            let in_exec = |a: u64| exec_ranges.iter().any(|&(lo, hi)| a >= lo && a < hi);
            let mut added = 0usize;
            for gf in funcs {
                let mut start = gf.start;
                let mut end = gf.end;
                // textStart == 0: start/end are text-relative (see
                // go_pclntab docs), so rebase by the text segment;
                // fall back to the pcHeader segment's addr.
                if !in_exec(start) {
                    let mut rebased = false;
                    for &(lo, _) in &exec_ranges {
                        if let Some(ns) = start.checked_add(lo)
                            && in_exec(ns)
                        {
                            end = end.checked_add(lo).unwrap_or(end);
                            start = ns;
                            rebased = true;
                            break;
                        }
                    }
                    if !rebased && start < seg_addr {
                        start = start.saturating_add(seg_addr);
                        end = end.saturating_add(seg_addr);
                    }
                }
                if let Some(f) = db.functions.iter_mut().find(|f| f.addr == start) {
                    if f.name.starts_with("sub_") {
                        f.name = gf.name;
                        f.end = end;
                    }
                } else {
                    // Sweep [start, end) from the containing segment
                    // (capped like discover's sweeps) before pushing.
                    let want = end.saturating_sub(start).min(0x1_0000) as usize;
                    let bytes = db.bytes_at(start, want);
                    let instructions = isa.sweep(&bytes, start);
                    db.functions.push(Function {
                        addr: start,
                        end,
                        name: gf.name,
                        instructions,
                        pseudo: Vec::new(),
                        prototype: String::new(),
                        debug_locals: Vec::new(),
                        library: None,
                    });
                }
                added += 1;
            }
            if added > 0 {
                db.load_messages.push(format!(
                    "[gopclntab] recovered {added} functions \
                     (pcHeader at +{off:#x} in {seg_name})"
                ));
            }
            // Whole-segment scan (validated pcHeader required):
            // buildVersion precedes .gopclntab in .rodata, so
            // scanning only after `off` would miss it.
            go_version = go_pclntab::detect_go_version(&db.segments[seg_idx].data, is64);
            db.functions.sort_by_key(|f| f.addr);
        }
    }
    db.functions.sort_by_key(|f| f.addr);
    db.functions
        .dedup_by(|a, b| a.addr == b.addr && a.name == b.name);
    for f in &mut db.functions {
        if f.end <= f.addr {
            f.end = f
                .instructions
                .last()
                .map(|i| i.addr + i.bytes.len() as u64)
                .unwrap_or(f.addr);
        }
    }
    scan_strings(db);
    mark("scan_strings", &t0, &mut last);
    annotate(db);
    discover(db);
    mark("discover", &t0, &mut last);
    annotate(db);
    mark("annotate2", &t0, &mut last);
    let sym_msgs = crate::symbols::apply(db);
    db.load_messages.extend(sym_msgs);
    let libmatch_msgs =
        crate::signatures::libmatch::apply(db, &crate::signatures::libmatch::builtin_signatures());
    db.load_messages.extend(libmatch_msgs);
    let sigbin_msgs = crate::signatures::apply_sigbin_files(db);
    db.load_messages.extend(sigbin_msgs);
    name_import_stubs(db);
    // Capture Itanium-mangled evidence before demangling hides the _Z names.
    let has_cpp_mangled = has_cpp_mangled_symbol(db);
    // Compiler detection reads raw ABI markers (`_R`, `type..`, `ada__`,
    // and the C++ `_Z`/`?` prefixes) from symbol names, so infer it
    // before the display demangling pass rewrites them.
    let inferred_compiler = if db.compiler.is_none() && go_version.is_none() {
        guess_compiler(db, false)
    } else {
        None
    };
    // Demangle Itanium/MSVC, Rust v0, Swift, Go and Ada function and
    // import names for display. Data-symbol names stay raw because RTTI
    // recovery matches `_ZTV`/`_ZTI`/`_ZTS` suffixes on them.
    {
        let mut demangled = 0usize;
        let mut imports_demangled = 0usize;
        for f in db.functions.iter_mut() {
            if crate::symbols::demangle::looks_mangled(&f.name) {
                let d = crate::symbols::demangle::demangle(&f.name);
                if d != f.name {
                    f.name = d;
                    demangled += 1;
                }
            }
        }
        for imp in db.imports.iter_mut() {
            if crate::symbols::demangle::looks_mangled(&imp.name) {
                let d = crate::symbols::demangle::demangle(&imp.name);
                if d != imp.name {
                    imp.name = d;
                    imports_demangled += 1;
                }
            }
        }
        if demangled > 0 {
            db.load_messages
                .push(format!("[demangle] demangled {demangled} function names"));
        }
        if imports_demangled > 0 {
            db.load_messages.push(format!(
                "[demangle] demangled {imports_demangled} import names"
            ));
        }
    }
    // Optional SigClient lookup; see docs/SIGSERVER.md for every env var
    // (DECOMPILATIONCRAFT_SIGCLIENT host:port gate, _TIMEOUT_MS, _USER,
    // _TEAM, _TOKEN, _TLS, _CA, _SERVER_NAME). Disabled when the gate is
    // unset or off.
    if let Some(cfg) = crate::signatures::sigclient::config_from_env() {
        let mut checked = 0usize;
        for f in db.functions.iter_mut() {
            if checked >= 20 {
                break;
            }
            if !f.name.starts_with("sub_") {
                continue;
            }
            let key: Vec<u8> = f
                .instructions
                .iter()
                .flat_map(|i| i.bytes.iter().copied())
                .take(64)
                .collect();
            if key.is_empty() {
                continue;
            }
            checked += 1;
            if let Ok(matches) = crate::signatures::sigclient::lookup(&cfg, &key)
                && let Some(m) = matches.first()
                && !m.name.is_empty()
            {
                db.load_messages
                    .push(format!("[SigClient] {} -> {}", f.name, m.name));
                f.name = m.name.clone();
            }
        }
    }
    annotate(db);
    {
        let rtti_msgs = crate::rtti::apply(db);
        db.load_messages.extend(rtti_msgs);
        let rtti_msgs = crate::rtti_msvc::apply(db);
        db.load_messages.extend(rtti_msgs);
        let seh_msgs = crate::seh::apply(db);
        db.load_messages.extend(seh_msgs);
        let fpc_msgs = crate::rtti_fpc::apply(db);
        let has_fpc_vmt = !fpc_msgs.is_empty();
        db.load_messages.extend(fpc_msgs);
        // FPC VMTs can trip the Delphi fallback header scan; prefer the
        // verified FPC layout when any FPC class was recovered.
        if !has_fpc_vmt {
            let delphi_msgs = crate::rtti_delphi::apply(db);
            db.load_messages.extend(delphi_msgs);
        }
        let propagate_msgs = crate::rtti::propagate::apply(db);
        db.load_messages.extend(propagate_msgs);
    }
    if db.compiler.is_none() {
        // Anchored Go buildVersion from the pclntab hook above
        // beats the generic guess; a loader-set compiler (e.g. an
        // ELF .comment GCC string) already won above.
        if let Some(ver) = go_version.take() {
            db.load_messages
                .push(format!("[gopclntab] Go version {ver}"));
            db.compiler = Some(format!("Go {ver}"));
        } else if let Some(compiler) = inferred_compiler {
            db.compiler = Some(compiler);
        }
    }
    if has_cpp_mangled {
        if db.compiler.is_none() {
            db.compiler = Some("C++ (mangled symbols)".to_string());
        } else {
            append_cpp_mangled_suffix(db);
        }
    }
    if db.assembler.is_none() {
        db.assembler = guess_assembler(db);
    }
    if db.calling_convention.is_none() {
        db.calling_convention = guess_calling_convention(db);
    }
    detect_libc(db);
    let proto_msgs = crate::signatures::prototypes::apply(db);
    db.load_messages.extend(proto_msgs);
    mark("pre-decompile", &t0, &mut last);
    crate::decompilers::HexRaysBackend::decompile_all_pub(db);
    mark("decompile_all", &t0, &mut last);
}

/// Scan raw bytes for ASCII strings (printable ASCII + tab), returning
/// at most `max_count` strings of length >= 6 found within the first
/// `max_bytes` bytes. Addresses are `base + offset`.
pub fn scan_ascii_strings(
    bytes: &[u8],
    base: u64,
    max_bytes: usize,
    max_count: usize,
) -> Vec<crate::model::DataString> {
    let limit = bytes.len().min(max_bytes);
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0usize;
    while i < limit {
        let b = bytes[i];
        let printable = (0x20..0x7f).contains(&b) || b == b'\t';
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start {
            if i - s >= 6 {
                let text = String::from_utf8_lossy(&bytes[s..i]).into_owned();
                out.push(DataString {
                    addr: base + s as u64,
                    text,
                    kind: StringKind::C,
                    ..Default::default()
                });
                if out.len() >= max_count {
                    return out;
                }
            }
            start = None;
        }
        i += 1;
    }
    if let Some(s) = start
        && limit - s >= 6
        && out.len() < max_count
    {
        let text = String::from_utf8_lossy(&bytes[s..limit]).into_owned();
        out.push(DataString {
            addr: base + s as u64,
            text,
            kind: StringKind::C,
            ..Default::default()
        });
    }
    // Also detect UTF-16LE ASCII-range strings (alternating zero bytes).
    if out.len() < max_count {
        let mut wide =
            scan_wide_strings(bytes, base, max_bytes, max_count.saturating_sub(out.len()));
        if !wide.is_empty() {
            out.append(&mut wide);
            out.sort_by_key(|s| s.addr);
            out.dedup_by(|a, b| a.addr == b.addr);
            if out.len() > max_count {
                out.truncate(max_count);
            }
        }
    }
    out
}

/// Scan raw bytes for UTF-16LE ASCII-range strings (printable ASCII byte
/// followed by 0x00), returning at most `max_count` strings of length >= 6.
pub fn scan_wide_strings(
    bytes: &[u8],
    base: u64,
    max_bytes: usize,
    max_count: usize,
) -> Vec<crate::model::DataString> {
    let limit = bytes.len().min(max_bytes);
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 1 < limit && out.len() < max_count {
        let b = bytes[i];
        let hi = bytes[i + 1];
        let printable = (0x20..0x7f).contains(&b) || b == b'\t';
        if printable && hi == 0 {
            let start = i;
            let mut j = i;
            let mut chars: Vec<u8> = Vec::new();
            while j + 1 < limit {
                let lo = bytes[j];
                let hi2 = bytes[j + 1];
                let ok = ((0x20..0x7f).contains(&lo) || lo == b'\t') && hi2 == 0;
                if !ok {
                    break;
                }
                chars.push(lo);
                j += 2;
            }
            if chars.len() >= 6 {
                out.push(DataString {
                    addr: base + start as u64,
                    text: String::from_utf8_lossy(&chars).into_owned(),
                    kind: StringKind::Utf16Le,
                    ..Default::default()
                });
            }
            i = if j > i { j } else { i + 2 };
        } else {
            i += 1;
        }
    }
    out
}
/// Scan raw bytes for Pascal ShortStrings and Delphi/FPC length-prefixed
/// AnsiString/UnicodeString/WideString records. `base + i` is the string
/// address: the length byte for ShortString, the first character for Delphi
/// strings. Work is bounded by a byte budget so hostile input stays linear.
pub fn scan_pascal_strings(
    bytes: &[u8],
    base: u64,
    max_bytes: usize,
    max_count: usize,
) -> Vec<DataString> {
    let limit = bytes.len().min(max_bytes);
    let mut out = Vec::new();
    let mut budget = limit.saturating_mul(8).max(4096);
    let mut i = 0usize;
    while i < limit && out.len() < max_count && budget > 0 {
        // Delphi/FPC AnsiString / UnicodeString: [codepage u32][len u32].
        if i >= 8 {
            let cp = u32::from_le_bytes([bytes[i - 8], bytes[i - 7], bytes[i - 6], bytes[i - 5]]);
            let len = u32::from_le_bytes([bytes[i - 4], bytes[i - 3], bytes[i - 2], bytes[i - 1]])
                as usize;
            if plausible_codepage(cp) && (MIN_SCAN_PASCAL_LEN..=MAX_SCAN_PASCAL_LEN).contains(&len)
            {
                // Codepage 1200 counts UTF-16 code units; other codepages
                // count bytes.
                let byte_len = if cp == 1200 {
                    len.saturating_mul(2)
                } else {
                    len
                };
                if byte_len <= MAX_SCAN_PASCAL_LEN
                    && i + byte_len < limit
                    && bytes[i + byte_len] == 0
                    && budget >= byte_len
                {
                    budget -= byte_len;
                    let text = if cp == 1200 {
                        (i + byte_len + 2 <= limit
                            && bytes[i + byte_len..i + byte_len + 2] == [0, 0])
                        .then(|| decode_utf16le(&bytes[i..i + byte_len]))
                        .flatten()
                    } else {
                        decode_ansi_bytes(&bytes[i..i + byte_len], cp)
                    };
                    if let Some(text) = text {
                        let kind = if cp == 1200 {
                            StringKind::DelphiWide
                        } else {
                            StringKind::DelphiAnsi
                        };
                        out.push(DataString {
                            addr: base + i as u64,
                            text,
                            kind,
                            encoding: Some(cp),
                        });
                        i += byte_len + 1;
                        continue;
                    }
                }
            }
        }
        // Delphi/FPC WideString (BSTR): [byte_len u32] at addr-4.
        if i >= 4 {
            let len = u32::from_le_bytes([bytes[i - 4], bytes[i - 3], bytes[i - 2], bytes[i - 1]])
                as usize;
            if (MIN_SCAN_PASCAL_LEN * 2..=MAX_SCAN_PASCAL_LEN).contains(&len)
                && len % 2 == 0
                && i + len + 2 <= limit
                && bytes[i + len..i + len + 2] == [0, 0]
                && budget >= len
            {
                budget -= len;
                if let Some(text) = decode_utf16le(&bytes[i..i + len]) {
                    out.push(DataString {
                        addr: base + i as u64,
                        text,
                        kind: StringKind::DelphiWide,
                        encoding: Some(1200),
                    });
                    i += len + 2;
                    continue;
                }
            }
        }
        // Pascal ShortString: [u8 len][len bytes].
        let len = bytes[i] as usize;
        if (MIN_SCAN_PASCAL_LEN..=255).contains(&len) && i + 1 + len <= limit && budget >= len {
            budget -= len;
            if let Some(text) = decode_ansi_bytes(&bytes[i + 1..i + 1 + len], 0) {
                out.push(DataString {
                    addr: base + i as u64,
                    text,
                    kind: StringKind::PascalShort,
                    ..Default::default()
                });
                i += 1 + len;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn kind_priority(kind: StringKind) -> u8 {
    match kind {
        StringKind::PascalShort | StringKind::DelphiAnsi | StringKind::DelphiWide => 0,
        StringKind::C | StringKind::Raw => 1,
        StringKind::Utf16Le => 2,
    }
}

pub fn scan_strings(db: &mut Database) {
    let mut found: Vec<(DataString, u8)> = Vec::new();
    for seg in &db.segments {
        if seg.executable {
            continue;
        }
        let mut start: Option<usize> = None;
        for (i, &b) in seg.data.iter().enumerate() {
            let printable = (0x20..0x7f).contains(&b) || b == b'\t';
            match (printable, start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    if i - s >= 4 {
                        let text = String::from_utf8_lossy(&seg.data[s..i]).into_owned();
                        found.push((
                            DataString {
                                addr: seg.addr + s as u64,
                                text,
                                kind: StringKind::C,
                                ..Default::default()
                            },
                            kind_priority(StringKind::C),
                        ));
                    }
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start
            && seg.data.len() - s >= 4
        {
            found.push((
                DataString {
                    addr: seg.addr + s as u64,
                    text: String::from_utf8_lossy(&seg.data[s..]).into_owned(),
                    kind: StringKind::C,
                    ..Default::default()
                },
                kind_priority(StringKind::C),
            ));
        }
        // Merge UTF-16LE ASCII-range strings and Pascal/Delphi strings.
        let mut wide = scan_wide_strings(&seg.data, seg.addr, seg.data.len(), usize::MAX / 2);
        for s in wide.drain(..) {
            found.push((s, kind_priority(StringKind::Utf16Le)));
        }
        let mut pascal = scan_pascal_strings(&seg.data, seg.addr, seg.data.len(), usize::MAX / 2);
        for s in pascal.drain(..) {
            let prio = kind_priority(s.kind);
            found.push((s, prio));
        }
    }
    found.sort_by_key(|(s, prio)| (s.addr, *prio));
    found.dedup_by_key(|(s, _)| s.addr);
    // Keep loader-supplied strings too (dedup by address wins existing).
    let known: std::collections::HashSet<u64> = db.strings.iter().map(|s| s.addr).collect();
    for (s, _) in found {
        if !known.contains(&s.addr) {
            db.strings.push(s);
        }
    }
    db.strings.sort_by_key(|s| s.addr);
}

/// Name PLT/thunk stub functions from their import. A stub left at the
/// auto-generated `sub_XXXX` name (or empty) whose address is an import's
/// stub address takes the import name. Call targets in `.plt.sec`/
/// `.plt.got` differ from the `.plt` address recorded for the import, so
/// a stub-shaped function (only endbr/nop before an indirect jmp/call
/// through a named GOT slot or import address) is named from that slot.
/// Only auto-generated names are replaced; user renames are preserved.
/// Callers already resolve through imports, so this also fixes the
/// pseudocode callee for `.plt.sec` targets, which falls back to the
/// (now renamed) function name.
fn name_import_stubs(db: &mut Database) {
    let mut import_by_addr: std::collections::HashMap<u64, String> =
        std::collections::HashMap::new();
    for imp in &db.imports {
        if let Some(a) = imp.addr {
            import_by_addr.entry(a).or_insert_with(|| imp.name.clone());
        }
    }
    for f in &mut db.functions {
        if !(f.name.is_empty() || f.name == Database::sub_name(f.addr)) {
            continue;
        }
        let stub_name = import_by_addr.get(&f.addr).cloned().or_else(|| {
            // Stub shape: endbr/nop prefix, then jmp/call through a
            // named GOT slot or an import address.
            for ins in f.instructions.iter().take(4) {
                if matches!(ins.mnemonic.trim(), "endbr64" | "endbr32" | "nop") {
                    continue;
                }
                if matches!(ins.kind, InstrKind::Jump | InstrKind::Call)
                    && let Some(rt) = ins.rip_target
                {
                    if let Some((_, name)) = db.got_names.iter().find(|(a, _)| *a == rt) {
                        return Some(name.clone());
                    }
                    if let Some(name) = import_by_addr.get(&rt) {
                        return Some(name.clone());
                    }
                }
                break;
            }
            None
        });
        if let Some(name) = stub_name
            && !name.is_empty()
        {
            f.name = name.clone();
            if let Some(first) = f.instructions.first_mut()
                && first.comment.is_none()
            {
                first.comment = Some(format!("; {name}"));
            }
        }
    }
}

/// Listing comments and named operands: `call printf`, `; "Usage: ..."`,
/// `; file.c:12`, internal targets as `loc_XXXX`.
pub fn annotate(db: &mut Database) {
    // Precomputed name/string maps (annotate runs 3x per load; linear
    // per-instruction scans over all functions are quadratic on big PEs).
    let mut name_map: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    for f in &db.functions {
        name_map.insert(f.addr, f.name.clone());
    }
    for imp in &db.imports {
        if let Some(a) = imp.addr {
            name_map.insert(a, imp.name.clone());
        }
    }
    for (addr, name) in &db.data_symbols {
        name_map.entry(*addr).or_insert_with(|| name.clone());
    }
    let string_map: std::collections::HashMap<u64, &str> = db
        .strings
        .iter()
        .map(|s| (s.addr, s.text.as_str()))
        .collect();
    let mut got_map: std::collections::HashMap<u64, &str> = std::collections::HashMap::new();
    for (addr, name) in &db.got_names {
        got_map.entry(*addr).or_insert(name.as_str());
    }
    let mut ranges: Vec<(u64, u64)> = db.functions.iter().map(|f| (f.addr, f.end)).collect();
    ranges.sort_unstable();
    let in_any_function = |t: u64| -> bool {
        let idx = ranges.partition_point(|&(start, _)| start <= t);
        idx > 0 && t < ranges[idx - 1].1
    };
    let mut plt_ranges: Vec<(u64, u64)> = db
        .segments
        .iter()
        .filter(|s| s.name == ".plt" || s.name == ".plt.sec")
        .map(|s| (s.addr, s.end()))
        .collect();
    plt_ranges.sort_unstable();
    let in_plt_segment = |t: u64| -> bool {
        let idx = plt_ranges.partition_point(|&(start, _)| start <= t);
        idx > 0 && t < plt_ranges[idx - 1].1
    };
    // Phase 1: compute replacements against the immutable database.
    let mut computed: Vec<Vec<(String, Option<String>)>> = Vec::with_capacity(db.functions.len());
    for (fi, func) in db.functions.iter().enumerate() {
        let mut rows = Vec::with_capacity(func.instructions.len());
        let mut prev_line: Option<String> = None;
        for ins in &func.instructions {
            let mut operands = ins.operands.clone();
            let mut comments: Vec<String> = Vec::new();
            if ins.comment.is_some() {
                comments.push(ins.comment.clone().unwrap());
            }
            if let Some(t) = ins.target {
                if let Some(name) = name_map.get(&t) {
                    if matches!(
                        ins.kind,
                        crate::model::InstrKind::Call
                            | crate::model::InstrKind::Jump
                            | crate::model::InstrKind::CondJump
                    ) {
                        operands = name.clone();
                    }
                } else if ins.kind == crate::model::InstrKind::Call && in_plt_segment(t) {
                    // Unnamed PLT stub: operands stay hex, the comment
                    // marks it as a PLT stub (no import name is known).
                    if !comments.iter().any(|c| c.contains("; PLT")) {
                        comments.push("; PLT".to_string());
                    }
                } else if in_any_function(t) {
                    // Internal target (not a function start): loc_XXXX.
                    operands = format!("loc_{t:X}");
                }
                let _ = fi;
            }
            if let Some(rt) = ins.rip_target {
                // GOT slot first: a RIP-relative GOT load names the slot's
                // symbol even though the slot bytes are not a string.
                // cstr_at is last (and empty strings never pre-empt a
                // name): a zeroed GOT/data slot reads back as "".
                // Indirect call/jmp names the slot (`call [__imp_printf]`)
                // before any string at the slot address; lea/mov keep
                // string-first order.
                if let Some(name) = got_map.get(&rt).copied() {
                    let c = format!("; {name}");
                    if !comments.iter().any(|e| e.contains(&c)) {
                        comments.push(c);
                    }
                } else if matches!(
                    ins.kind,
                    crate::model::InstrKind::Call | crate::model::InstrKind::Jump
                ) && let Some(name) = name_map.get(&rt)
                {
                    comments.push(format!("; {name}"));
                } else if let Some(s) = string_map.get(&rt).map(|s| *s) {
                    let c = format!("; {}", crate::pseudocode::quote(s));
                    if !comments.iter().any(|e| e.contains(&c)) {
                        comments.push(c);
                    }
                } else if let Some(name) = name_map.get(&rt) {
                    let c = format!("; {name}");
                    if !comments.iter().any(|e| e.contains(&c)) {
                        comments.push(c);
                    }
                } else if let Some(s) = db.typed_string_at(rt)
                    && !s.text.is_empty()
                {
                    let c = format!("; {}", crate::pseudocode::quote(&s.text));
                    if !comments.iter().any(|e| e.contains(&c)) {
                        comments.push(c);
                    }
                }
            }
            if let Some(line) = db.line_info.get(&ins.addr)
                && prev_line.as_ref() != Some(line)
            {
                let c = format!("; {line}");
                if !comments.iter().any(|e| e.contains(&c)) {
                    comments.push(c);
                }
                prev_line = Some(line.clone());
            }
            let _ = fi;
            rows.push((operands, (!comments.is_empty()).then(|| comments.join(" "))));
        }
        computed.push(rows);
    }
    // Phase 2: apply.
    for (func, rows) in db.functions.iter_mut().zip(&computed) {
        for (ins, (operands, comment)) in func.instructions.iter_mut().zip(rows) {
            ins.operands = operands.clone();
            ins.comment = comment.clone();
        }
    }
}

/// Add a `sub_XXXX` function for every eligible direct target inside an
/// executable segment that is not already a function or import: a `call`
/// target, or a `jmp`/conditional-jump target outside the containing
/// function's `[addr, end)` range (a tail call). Jump targets inside the
/// containing function are branch targets, not function entries.
pub fn discover(db: &mut Database) {
    for _round in 0..4 {
        let mut known: HashSet<u64> = db.functions.iter().map(|f| f.addr).collect();
        // Imports carry their PLT stub address when known (e.g. the ELF
        // loader's rela.plt mapping), so this exact match already skips
        // PLT stubs; an import with `addr: None` has no stub to match.
        for imp in &db.imports {
            if let Some(a) = imp.addr {
                known.insert(a);
            }
        }
        let mut starts: Vec<u64> = db.functions.iter().map(|f| f.addr).collect();
        starts.sort_unstable();
        let mut targets: Vec<u64> = Vec::new();
        for f in &db.functions {
            for ins in &f.instructions {
                let Some(t) = ins.target else {
                    continue;
                };
                if t == 0 || known.contains(&t) {
                    continue;
                }
                let eligible = match ins.kind {
                    InstrKind::Call => true,
                    InstrKind::Jump | InstrKind::CondJump => !(t >= f.addr && t < f.end),
                    _ => false,
                };
                if eligible {
                    targets.push(t);
                }
            }
        }
        targets.sort_unstable();
        targets.dedup();
        let mut added = false;
        let isa = crate::isa::for_database(db);
        for (ti, t) in targets.iter().copied().enumerate() {
            if db.functions.len() >= 1024 {
                break;
            }
            // Bound by the next known function start or the segment end.
            // (`starts` is the sorted snapshot taken at round start.)
            let mut bound = db
                .segments
                .iter()
                .find(|s| s.executable && s.contains(t))
                .map(|s| s.end())
                .unwrap_or(t);
            let next_idx = starts.partition_point(|a| *a <= t);
            if next_idx < starts.len() && starts[next_idx] < bound {
                bound = starts[next_idx];
            }
            if let Some(&next_t) = targets.get(ti + 1) {
                if next_t > t && next_t < bound {
                    bound = next_t;
                }
            }
            let want = (bound - t).min(0x8000) as usize;
            if want < 4 {
                continue;
            }
            let bytes = db.bytes_at(t, want);
            if bytes.len() < 4 {
                continue;
            }
            let mut instructions = isa.sweep(&bytes, t);
            if instructions.is_empty() {
                continue;
            }
            // Truncate after the first ret that is followed only by
            // padding (int3/zero/nop), avoiding huge sweeps into the
            // next function on big binaries.
            if let Some(ri) = instructions.iter().position(|i| i.mnemonic == "ret") {
                let rest_padding = instructions[ri + 1..]
                    .iter()
                    .all(|i| i.bytes.iter().all(|b| matches!(b, 0xCC | 0x00 | 0x90)));
                if rest_padding {
                    instructions.truncate(ri + 1);
                }
            }
            let end = instructions
                .iter()
                .rev()
                .find(|i| matches!(i.mnemonic.as_str(), "ret" | "leave"))
                .map(|i| i.addr + i.bytes.len() as u64)
                .unwrap_or_else(|| {
                    instructions
                        .last()
                        .map(|i| i.addr + i.bytes.len() as u64)
                        .unwrap_or(t)
                });
            db.functions.push(Function {
                addr: t,
                end,
                name: Database::sub_name(t),
                instructions,
                pseudo: Vec::new(),
                prototype: String::new(),
                debug_locals: Vec::new(),
                library: None,
            });
            added = true;
        }
        db.functions.sort_by_key(|f| f.addr);
        if !added {
            break;
        }
    }
}

fn detect_libc(db: &mut Database) {
    // Avoid duplicating on repeated finalize.
    if db.load_messages.iter().any(|m| m.starts_with("[libc]")) {
        return;
    }

    let mut needles: Vec<String> = Vec::new();
    for imp in &db.imports {
        needles.push(imp.name.clone());
    }
    for f in &db.functions {
        needles.push(f.name.clone());
    }
    for s in &db.strings {
        needles.push(s.text.clone());
    }
    for seg in &db.segments {
        needles.push(seg.name.clone());
    }
    let hay = needles.join("\n");
    let hay_lower = hay.to_lowercase();

    let seg_contains = |needle: &[u8]| -> bool {
        db.segments
            .iter()
            .any(|seg| seg.data.windows(needle.len()).any(|w| w == needle))
    };
    let has = |needle: &str| hay_lower.contains(&needle.to_lowercase());
    let has_bytes = |needle: &[u8]| seg_contains(needle);

    let mut found: Option<(&str, String)> = None;

    // Bionic (Android) - check before generic libc markers.
    if has("__bionic_") || has_bytes(b"__bionic_") {
        found = Some(("bionic", "symbol __bionic_".into()));
    } else if has_bytes(b"/system/bin/linker") {
        found = Some(("bionic", "/system/bin/linker reference".into()));
    } else if has("linker64") || has_bytes(b"linker64") {
        found = Some(("bionic", "linker64 reference".into()));
    }

    // musl.
    if found.is_none() {
        if has("ld-musl") || has_bytes(b"ld-musl") {
            found = Some(("musl", "ld-musl interpreter/reference".into()));
        } else if has("__dls3") {
            found = Some(("musl", "symbol __dls3".into()));
        } else if has("musl libc") || has_bytes(b"musl libc") {
            found = Some(("musl", "musl libc string".into()));
        } else if has("musl") || has_bytes(b"musl") {
            found = Some(("musl", "musl marker".into()));
        }
    }

    // uClibc / uClibc-ng.
    if found.is_none() {
        if has("ld-uclibc") || has_bytes(b"ld-uClibc") || has_bytes(b"ld-uclibc") {
            found = Some(("uClibc", "ld-uClibc interpreter/reference".into()));
        } else if has("__uclibc_main") {
            found = Some(("uClibc", "symbol __uClibc_main".into()));
        } else if has("uclibc-ng") || has_bytes(b"uClibc-ng") || has_bytes(b"uclibc-ng") {
            found = Some(("uClibc-ng", "uClibc-ng string".into()));
        } else if has("uclibc") || has_bytes(b"uClibc") {
            found = Some(("uClibc", "uClibc string".into()));
        }
    }

    // dietlibc.
    if found.is_none() && (has("__dietlibc_") || has("dietlibc") || has_bytes(b"dietlibc")) {
        found = Some(("dietlibc", "dietlibc marker".into()));
    }

    // newlib.
    if found.is_none() {
        if has("_newlib_version") || has_bytes(b"_newlib_version") {
            found = Some(("newlib", "symbol _newlib_version".into()));
        } else if has("newlib") || has_bytes(b"newlib") {
            found = Some(("newlib", "newlib string".into()));
        }
    }

    // glibc.
    if found.is_none() {
        if has("glibc_") || has("__glibc_") || has_bytes(b"GLIBC_") || has_bytes(b"__GLIBC_") {
            found = Some(("glibc", "GLIBC marker".into()));
        } else if has("ld-linux") || has_bytes(b"ld-linux") {
            found = Some(("glibc", "ld-linux interpreter".into()));
        } else if has("libc.so.6") || has_bytes(b"libc.so.6") {
            found = Some(("glibc", "libc.so.6 reference".into()));
        } else if has("gnu_get_libc_version") {
            found = Some(("glibc", "gnu_get_libc_version symbol".into()));
        } else if has("__libc_start_main") {
            // Common glibc startup symbol; may also appear with other libcs.
            found = Some(("glibc", "symbol __libc_start_main".into()));
        }
    }

    // MSVCRT / UCRT (Windows).
    if found.is_none() {
        if has("ucrtbase")
            || has_bytes(b"ucrtbase")
            || has("api-ms-win-crt")
            || has_bytes(b"api-ms-win-crt")
        {
            let ev = if has("ucrtbase") || has_bytes(b"ucrtbase") {
                "ucrtbase"
            } else {
                "api-ms-win-crt"
            };
            found = Some(("UCRT", format!("{ev} reference")));
        } else if has("msvcrt") || has_bytes(b"msvcrt") || has_bytes(b"MSVCR") {
            let ev = if has("msvcrt") || has_bytes(b"msvcrt") {
                "msvcrt"
            } else {
                "MSVCR* reference"
            };
            found = Some(("MSVCRT", format!("{ev} reference")));
        }
    }

    if let Some((name, reason)) = found {
        db.load_messages
            .push(format!("[libc] {name} (detected from {reason})"));
    }
}

fn is_cpp_mangled_symbol(name: &str) -> bool {
    let name = name.trim_end_matches("@plt");
    (name.starts_with("_Z") && name.len() > 2) || (name.starts_with("__Z") && name.len() > 3)
}

fn has_cpp_mangled_symbol(db: &Database) -> bool {
    db.imports.iter().any(|i| is_cpp_mangled_symbol(&i.name))
        || db.functions.iter().any(|f| is_cpp_mangled_symbol(&f.name))
}

fn append_cpp_mangled_suffix(db: &mut Database) {
    if let Some(c) = &mut db.compiler {
        let lower = c.to_lowercase();
        if !c.contains("C++") && !lower.contains("rustc") && !lower.contains("go (") {
            c.push_str(" — C++ (mangled symbols)");
        }
    }
}

/// Kind of compiler identification a string-signature row performs:
/// either a fixed label or a version extracted from the matched
/// string. `Delphi` is a co-occurrence check over the whole string
/// set (see [`compiler_from_string_signatures`]).
enum StringSignatureKind {
    Label(&'static str),
    GoVersion,
    FreePascal,
    Delphi,
    GccBanner,
    ClangVersion,
    RustcVersion,
    GnatVersion,
}

/// Specificity-ordered whole-binary string signatures: distinctive
/// vendor/runtime literals only, the weakest (`mingw`, MSVC CRT
/// banner) last. Generic class-name strings (`TForm`, ...) match no
/// row. Libc literals (musl/glibc/uClibc) are deliberately absent:
/// they name a libc, not a compiler, and stay with `detect_libc`.
static STRING_SIGNATURES: &[(&str, StringSignatureKind)] = &[
    ("go1.", StringSignatureKind::GoVersion),
    ("free pascal", StringSignatureKind::FreePascal),
    ("borland", StringSignatureKind::Delphi),
    ("delphi", StringSignatureKind::Delphi),
    ("codegear", StringSignatureKind::Delphi),
    ("embarcadero", StringSignatureKind::Delphi),
    ("vcl.forms", StringSignatureKind::Delphi),
    ("system.sysutils", StringSignatureKind::Delphi),
    ("rustc version", StringSignatureKind::RustcVersion),
    ("clang version", StringSignatureKind::ClangVersion),
    ("__gnat", StringSignatureKind::Label("GNAT (Ada)")),
    ("libgnat", StringSignatureKind::Label("GNAT (Ada)")),
    ("gnat version", StringSignatureKind::GnatVersion),
    ("gcc: (gnu)", StringSignatureKind::GccBanner),
    ("gcc:", StringSignatureKind::GccBanner),
    ("mingw", StringSignatureKind::Label("GCC/MinGW")),
    ("microsoft (r) c/c++", StringSignatureKind::Label("MSVC")),
];

/// Identify a compiler from whole-binary printable strings alone.
/// Weak evidence by construction: callers run this only when the
/// strong signals (DWARF producer, `.comment`, Rich header) found
/// nothing, and every result ends in `(inferred)` so a later DWARF
/// producer can still replace it (see
/// `symbols::dwarf::producer_may_replace_compiler`).
pub fn compiler_from_string_signatures(strings: &[String]) -> Option<String> {
    let lowers: Vec<String> = strings.iter().map(|s| s.to_lowercase()).collect();
    for (needle, kind) in STRING_SIGNATURES {
        for (text, lower) in strings.iter().zip(lowers.iter()) {
            if !lower.contains(needle) {
                continue;
            }
            let label = match kind {
                StringSignatureKind::Label(label) => Some(label.to_string()),
                StringSignatureKind::GoVersion => go_version_label(lower),
                StringSignatureKind::FreePascal => Some(free_pascal_label(lower)),
                StringSignatureKind::Delphi => delphi_string_label(&lowers),
                StringSignatureKind::GccBanner => gcc_banner_label(text),
                StringSignatureKind::ClangVersion => banner_label(text, "clang version"),
                StringSignatureKind::RustcVersion => banner_label(text, "rustc version"),
                StringSignatureKind::GnatVersion => gnat_version_label(lower),
            };
            if let Some(label) = label {
                return Some(format!("{label} (inferred)"));
            }
        }
    }
    None
}

fn banner_label(text: &str, marker: &str) -> Option<String> {
    let pos = text.find(marker)?;
    let short = text[pos..].split('(').next().unwrap_or(&text[pos..]).trim();
    if short.is_empty() {
        None
    } else {
        Some(short.to_string())
    }
}

fn version_token(rest: &str) -> String {
    rest.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
        .collect()
}

fn go_version_label(lower: &str) -> Option<String> {
    let bytes = lower.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = lower[from..].find("go1.") {
        let at = from + rel;
        let mut end = at;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'+' | b'-'))
        {
            end += 1;
        }
        let after_go = &lower[at + 2..end];
        // Boundary check: "cargo1.x" must not read as a Go version.
        let boundary = at == 0 || !bytes[at - 1].is_ascii_alphabetic();
        let valid = boundary
            && match after_go.split_once('.') {
                Some((major, minor)) => {
                    !major.is_empty()
                        && major.bytes().all(|b| b.is_ascii_digit())
                        && minor.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
                }
                None => false,
            };
        if valid {
            return Some(format!("Go {after_go}"));
        }
        from = at + "go1.".len();
    }
    None
}

fn free_pascal_label(lower: &str) -> String {
    if let Some(at) = lower.find("version") {
        let tok = version_token(lower[at + "version".len()..].trim_start());
        if tok.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) && tok.contains('.') {
            return format!("Free Pascal {tok}");
        }
    }
    "Free Pascal".to_string()
}

fn delphi_string_label(lowers: &[String]) -> Option<String> {
    const VENDOR: [&str; 3] = ["borland", "codegear", "embarcadero"];
    const DELPHI: [&str; 6] = [
        "delphi",
        "system.sysutils",
        "system.classes",
        "vcl.forms",
        "vcl.controls",
        "vcl.stdctrls",
    ];
    let distinct = |markers: &[&str]| {
        markers
            .iter()
            .filter(|m| lowers.iter().any(|s| s.contains(**m)))
            .count()
    };
    let vendor = distinct(&VENDOR);
    let delphi = distinct(&DELPHI);
    // One vendor/product pairing ("Borland Delphi", "Embarcadero
    // ... Vcl.Forms") or two Delphi RTL markers; a lone "Delphi" or
    // "Borland" mention, or a bare VCL class name, stays unclaimed.
    if (vendor >= 1 && delphi >= 1) || delphi >= 2 {
        Some("Borland Delphi".to_string())
    } else {
        None
    }
}

fn gcc_banner_label(text: &str) -> Option<String> {
    let at = text.find("GCC:")?;
    let rest = text[at + "GCC:".len()..].trim();
    if let Some(ver) = rest.split_whitespace().next_back()
        && ver.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
    {
        return Some(format!("GCC {ver}"));
    }
    if rest.contains("(GNU)") {
        Some("GCC".to_string())
    } else {
        None
    }
}

fn gnat_version_label(lower: &str) -> Option<String> {
    let at = lower.find("gnat version")?;
    let tok = version_token(lower[at + "gnat version".len()..].trim_start());
    if tok.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) && tok.contains('.') {
        Some(format!("GNAT {tok}"))
    } else {
        Some("GNAT".to_string())
    }
}

fn guess_compiler(db: &Database, include_cpp_mangled: bool) -> Option<String> {
    let mut has_rust = false;
    let mut has_go = false;
    let mut has_gnat = false;
    let mut has_mingw = false;
    let mut has_msvc = false;
    let mut has_gcc = false;
    let mut has_clang = false;
    let mut has_metrowerks = false;
    let mut has_delphi = false;

    let scan = |s: &str,
                has_rust: &mut bool,
                has_go: &mut bool,
                has_mingw: &mut bool,
                has_msvc: &mut bool,
                has_gcc: &mut bool,
                has_clang: &mut bool,
                has_metrowerks: &mut bool,
                has_gnat: &mut bool,
                has_delphi: &mut bool| {
        let l = s.to_lowercase();
        if l.contains("rustc_demangle")
            || l.contains("__rust_")
            || l.contains("core::panicking")
            || l.contains("rust_begin_unwind")
            || s.starts_with("_R")
        {
            *has_rust = true;
        }
        if l.contains(".gopclntab")
            || l.contains("go.buildid")
            || l == "runtime.main"
            || l.starts_with("go.")
            || l.starts_with("runtime.")
            || l.starts_with("type..")
        {
            *has_go = true;
        }
        if l.contains("ada__")
            || l.contains("__gnat")
            || l.contains("gnat_stub")
            || l.contains("_ada_")
            || l.contains("system__")
        {
            *has_gnat = true;
        }
        if l.contains("__mingw") || l.contains("mingw32") {
            *has_mingw = true;
        }
        if l.contains("_msc_ver")
            || l.contains("msvcrt")
            || l.contains("vcruntime")
            || l.contains("__cxxframehandler")
        {
            *has_msvc = true;
        }
        if l.contains("__gcc") || l.contains("__gnu_") {
            *has_gcc = true;
        }
        if l.contains("__clang") {
            *has_clang = true;
        }
        if l.contains("metrowerks")
            || l.contains("codewarrior")
            || l.contains("__cw")
            || l.contains("mwms")
            || l.contains("mwld")
        {
            *has_metrowerks = true;
        }
        if l.contains("borland")
            || l.contains("delphi")
            || l.contains("system.sysutils")
            || l.contains("vcl")
            || l.contains("__borlandc__")
            || l.contains(".bpl")
            || l.contains("codegear")
        {
            *has_delphi = true;
        }
    };

    for seg in &db.segments {
        scan(
            &seg.name,
            &mut has_rust,
            &mut has_go,
            &mut has_mingw,
            &mut has_msvc,
            &mut has_gcc,
            &mut has_clang,
            &mut has_metrowerks,
            &mut has_gnat,
            &mut has_delphi,
        );
    }
    for imp in &db.imports {
        scan(
            &imp.name,
            &mut has_rust,
            &mut has_go,
            &mut has_mingw,
            &mut has_msvc,
            &mut has_gcc,
            &mut has_clang,
            &mut has_metrowerks,
            &mut has_gnat,
            &mut has_delphi,
        );
    }
    for f in &db.functions {
        scan(
            &f.name,
            &mut has_rust,
            &mut has_go,
            &mut has_mingw,
            &mut has_msvc,
            &mut has_gcc,
            &mut has_clang,
            &mut has_metrowerks,
            &mut has_gnat,
            &mut has_delphi,
        );
    }
    for s in &db.strings {
        scan(
            &s.text,
            &mut has_rust,
            &mut has_go,
            &mut has_mingw,
            &mut has_msvc,
            &mut has_gcc,
            &mut has_clang,
            &mut has_metrowerks,
            &mut has_gnat,
            &mut has_delphi,
        );
        if s.text.contains("clang version") {
            has_clang = true;
        }
        if s.text.contains("GCC:") {
            has_gcc = true;
        }
    }

    if has_go {
        return Some("Go (inferred)".to_string());
    }
    if has_rust {
        return Some("rustc (inferred)".to_string());
    }
    if has_gnat {
        return Some("GNAT (Ada)".to_string());
    }
    if has_metrowerks {
        return Some("Metrowerks CodeWarrior (inferred)".to_string());
    }
    if include_cpp_mangled && has_cpp_mangled_symbol(db) {
        if has_clang {
            return Some("clang (inferred) — C++ (mangled symbols)".to_string());
        }
        if has_mingw || has_gcc {
            return Some("GCC/MinGW (inferred) — C++ (mangled symbols)".to_string());
        }
        if has_msvc {
            return Some("MSVC (inferred) — C++ (mangled symbols)".to_string());
        }
        return Some("C++ (mangled symbols)".to_string());
    }
    if has_clang {
        return Some("clang (inferred)".to_string());
    }
    if has_mingw || has_gcc {
        return Some("GCC/MinGW (inferred)".to_string());
    }
    if has_msvc {
        return Some("MSVC (inferred)".to_string());
    }
    if has_delphi {
        return Some("Borland Delphi (inferred)".to_string());
    }

    // Weak format-based fallback.
    match db.format.as_str() {
        "pe" | "coff" => None, // could be either; avoid wrong claim
        _ => None,
    }
}

fn guess_assembler(db: &Database) -> Option<String> {
    assembler::identify_assembler(&assembler::AssemblerEvidence {
        banners: &[],
        sections: &[],
        rich_products: &[],
        compiler: db.compiler.as_deref(),
        isa: &db.isa,
        msvc_link: false,
    })
}

fn guess_calling_convention(db: &Database) -> Option<String> {
    let format = db.format.as_str();
    if let Some(rules) = crate::decompiler::abi::rules_for(db) {
        let name = match (format, rules.name) {
            ("raw", "System V AMD64 ABI") => "System V AMD64 ABI (assumed)",
            ("raw", "cdecl (i386 SysV)") => "cdecl (assumed)",
            ("pe" | "coff", "cdecl (i386 SysV)") => "x86 cdecl/fastcall (Windows)",
            _ => rules.name,
        };
        return Some(name.to_string());
    }
    match format {
        "elf" => Some("unknown".to_string()),
        "pe" | "coff" => Some(
            match db.isa.as_str() {
                "aarch32" | "aarch32be" => "Windows ARM (AAPCS)",
                _ => "x86 cdecl/fastcall (Windows)",
            }
            .to_string(),
        ),
        "macho" => Some("unknown".to_string()),
        "raw" => Some("unknown".to_string()),
        _ => None,
    }
}

/// Helper for loaders: build a segment from file bytes.
pub fn segment(
    name: &str,
    addr: u64,
    data: Vec<u8>,
    file_offset: u64,
    executable: bool,
    writable: bool,
) -> Segment {
    Segment {
        name: name.to_string(),
        addr,
        data,
        file_offset,
        executable,
        writable,
    }
}
