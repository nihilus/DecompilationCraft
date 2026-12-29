//! Debug-symbol parsers (DWARF from ELF sections, PDB/MSF+GSI for PE)
//! and their application to a loaded database: rename `sub_` functions
//! to their debug names, attach locals, and fill line info. Messages are
//! returned for the Output pane, IDA-style.

pub mod adaheader;
pub mod cheader;
pub mod csheader;
pub mod demangle;
pub mod dwarf;
pub mod goheader;
pub mod pascalheader;
pub mod pdb;
pub mod rustheader;
pub mod stabs;

use crate::model::Database;

/// Apply whatever debug info the database carries. Returns log lines.
pub fn apply(db: &mut Database) -> Vec<String> {
    let mut msgs = Vec::new();
    // STABS (classic .stab/.stabstr debug tables).
    {
        let stab = db
            .debug_sections
            .iter()
            .find(|(n, _)| n == "stab")
            .map(|(_, d)| d.clone());
        let stabstr = db
            .debug_sections
            .iter()
            .find(|(n, _)| n == "stabstr")
            .map(|(_, d)| d.clone());
        if let (Some(stab), Some(stabstr)) = (stab, stabstr) {
            let syms = stabs::parse(&stab, &stabstr);
            let analysis = stabs::analyze(&syms);
            let mut renamed = 0usize;
            let mut prototypes = 0usize;
            let mut typed_locals = 0usize;
            for sf in &analysis.functions {
                // Stab addresses can be unrelocated (0) in ELF; fall back to
                // the symbol-table name, which the loader already applied.
                let idx = db
                    .function_index_exact(sf.addr)
                    .or_else(|| db.functions.iter().position(|f| f.name == sf.name));
                let Some(idx) = idx else { continue };
                let f = &mut db.functions[idx];
                if f.name.starts_with("sub_") && !sf.name.is_empty() {
                    f.name = sf.name.clone();
                    renamed += 1;
                }
                if !sf.prototype.is_empty() {
                    if f.prototype.is_empty() {
                        f.prototype = sf.prototype.clone();
                    }
                    // `finalize` decompiles after this pass and rewrites
                    // `prototype` from pseudocode, so keep the STABS
                    // prototype as a debug-locals marker too (the DWARF
                    // inlined-marker precedent below).
                    let marker = format!("[STABS] {}", sf.prototype);
                    if !f.debug_locals.iter().any(|l| l == &marker) {
                        f.debug_locals.push(marker);
                    }
                    prototypes += 1;
                }
                for loc in &sf.locals {
                    if !f.debug_locals.iter().any(|l| l == loc) {
                        f.debug_locals.push(loc.clone());
                        typed_locals += 1;
                    }
                }
            }
            let mut types_added = 0usize;
            for agg in &analysis.aggregates {
                if !db.local_types.iter().any(|t| t.name == agg.name) {
                    db.local_types.push(crate::model::LocalType {
                        name: agg.name.clone(),
                        size: agg.size,
                        fields: agg.fields.clone(),
                    });
                    types_added += 1;
                }
            }
            for (name, _) in &analysis.typedefs {
                if !db.local_types.iter().any(|t| t.name == *name) {
                    db.local_types.push(crate::model::LocalType {
                        name: name.clone(),
                        size: 0,
                        fields: Vec::new(),
                    });
                    types_added += 1;
                }
            }
            let line_rows = analysis.line_info.len();
            db.line_info
                .extend(analysis.line_info.iter().map(|(a, t)| (*a, t.clone())));
            msgs.push(format!(
                "[STABS] {} symbols, {} functions ({} renamed, {} prototypes, {} typed locals), {} types ({} added), {} source file(s), {} globals, {} line rows{}",
                syms.len(),
                analysis.functions.len(),
                renamed,
                prototypes,
                typed_locals,
                analysis.type_count,
                types_added,
                analysis.source_files.len(),
                analysis.globals.len(),
                line_rows,
                if analysis.source_files.is_empty() {
                    String::new()
                } else {
                    format!(": {}", analysis.source_files.join(", "))
                }
            ));
        }
    }
    if db.debug_sections.iter().any(|(n, _)| n == "debug_info") {
        match dwarf::parse_with_types(db) {
            Ok((funcs, inlined, line_info, _producer, dwarf_types, dwarf_enumerators)) => {
                let mut renamed = 0;
                let mut locals = 0;
                let mut locations = 0;
                for df in &funcs {
                    // Exact DWARF frame facts, with formal parameters
                    // strictly separate from local variables. Consumed
                    // by the pattern lifter through `db.dwarf_frame`.
                    let frame = dwarf::DwarfFrameInfo::from_function(df);
                    db.dwarf_frame.insert(df.addr, frame);
                    if let Some(idx) = db.function_index_exact(df.addr) {
                        let f = &mut db.functions[idx];
                        if f.name != df.name {
                            f.name = df.name.clone();
                            renamed += 1;
                        }
                        // `Function.debug_locals` keeps the flat
                        // name+location list for frontends and legacy
                        // fixtures; it is not used to distinguish
                        // parameters from locals.
                        let mut names = df.params.clone();
                        names.extend(df.locals.iter().cloned());
                        if !names.is_empty() {
                            f.debug_locals = names;
                            locals += df.params.len() + df.locals.len();
                        }
                        for (name, loc) in df.param_locations.iter().chain(&df.local_locations) {
                            if f.debug_locals.iter().any(|s| s == name) {
                                let entry = format!("{name}@{loc}");
                                if !f.debug_locals.iter().any(|s| s == &entry) {
                                    f.debug_locals.push(entry);
                                    locations += 1;
                                }
                            }
                        }
                    }
                }
                let lines = line_info.len();
                db.line_info.extend(line_info);

                // Types from DWARF type DIEs, merged like the STABS
                // aggregates above (dedup by name), except that an
                // existing entry with no size/fields (e.g. a STABS
                // typedef stub) is upgraded from the DWARF entry.
                let dwarf_type_count = dwarf_types.len();
                let dwarf_enumerator_count = dwarf_enumerators.len();
                let mut types_added = 0usize;
                let mut types_upgraded = 0usize;
                for t in dwarf_types {
                    if let Some(existing) = db.local_types.iter_mut().find(|x| x.name == t.name) {
                        let mut upgraded = false;
                        if existing.size == 0 && t.size != 0 {
                            existing.size = t.size;
                            upgraded = true;
                        }
                        if existing.fields.is_empty() && !t.fields.is_empty() {
                            existing.fields = t.fields;
                            upgraded = true;
                        }
                        if upgraded {
                            types_upgraded += 1;
                        }
                    } else {
                        db.local_types.push(t);
                        types_added += 1;
                    }
                }
                let mut enumerators_added = 0usize;
                for e in dwarf_enumerators {
                    if !db.enumerators.iter().any(|(n, _)| n == &e.0) {
                        db.enumerators.push(e);
                        enumerators_added += 1;
                    }
                }

                // Apply inlined subroutines: mark the containing function
                // with the nesting chain and resolved call site, keep the
                // records for pseudocode annotation, and never mint empty-
                // body synthetic Function entries: inline code belongs to
                // a real function's instruction stream, so a 0-instruction
                // stub would only pollute decompile_all_pub.
                let mut inlined_marked = 0usize;
                for inl in &inlined {
                    if inl.addr == 0 {
                        continue;
                    }
                    let display = inlined_display_name(inl);
                    let marker = match inlined_call_site(inl) {
                        Some(site) => format!(
                            "[DWARF] inlined {} @ {:#x} called from {}",
                            display, inl.addr, site
                        ),
                        None => format!("[DWARF] inlined {} @ {:#x}", display, inl.addr),
                    };
                    if let Some(owner) = db.function_index_at(inl.addr) {
                        let owner_name = db.functions[owner].name.clone();
                        let owner_marker = format!("{marker} inside {owner_name}");
                        db.load_messages.push(owner_marker.clone());
                        let locals = &mut db.functions[owner].debug_locals;
                        if !locals.iter().any(|s| s == &owner_marker) {
                            locals.push(owner_marker);
                            inlined_marked += 1;
                        }
                    } else {
                        db.load_messages.push(marker);
                    }
                }
                db.dwarf_inlined = inlined.clone();

                msgs.push(format!(
                    "[DWARF] {} subprograms ({} renamed), {} locals ({} locations), {} inlined ({} marked, {} synthetic), {} types ({} added, {} upgraded), {} enumerators ({} added), {} line rows",
                    funcs.len(),
                    renamed,
                    locals,
                    locations,
                    inlined.len(),
                    inlined_marked,
                    0,
                    dwarf_type_count,
                    types_added,
                    types_upgraded,
                    dwarf_enumerator_count,
                    enumerators_added,
                    lines
                ));
            }
            Err(e) => msgs.push(format!("[DWARF] parse failed: {e}")),
        }
        msgs.extend(dwarf::apply_debug_macro(db));
        msgs.extend(dwarf::apply_dwarf_producer(db));
    }
    // Separate debug files named by .gnu_debuglink / .gnu_debugaltlink
    // sections (absent in-binary DWARF on a stripped binary still gets
    // its symbols here): CRC-checked debuglink first, then the
    // build-id-checked supplementary altlink file.
    if let Some(p) = db.path.clone() {
        msgs.extend(dwarf::apply_external_debuglink(db, Some(&p)));
        msgs.extend(dwarf::apply_external_debugaltlink(db, Some(&p)));
    }
    // PDB: the path named by the PE CodeView record, resolved next to the
    // executable; or a same-stem .pdb sitting beside it.
    let pdb_path = db.pdb_path.clone().or_else(|| {
        db.path.as_ref().and_then(|p| {
            let cand = p.with_extension("pdb");
            cand.exists().then_some(cand.to_string_lossy().into_owned())
        })
    });
    if let Some(pdb_path) = pdb_path {
        let resolved = resolve_pdb_path(db, &pdb_path);
        match resolved {
            Some(bytes) => match pdb::parse(&bytes) {
                Ok(info) => {
                    let mut renamed = 0;
                    for (name, addr) in &info.publics {
                        if let Some(idx) = db.function_index_exact(*addr) {
                            if db.functions[idx].name.starts_with("sub_") {
                                db.functions[idx].name = name.clone();
                                renamed += 1;
                            }
                        }
                    }
                    msgs.push(format!(
                        "[PDB] {}: {} streams, {} modules, {} publics ({} renamed)",
                        pdb_path,
                        info.streams.len(),
                        info.modules.len(),
                        info.publics.len(),
                        renamed
                    ));
                    for m in info.modules.iter().take(20) {
                        msgs.push(format!("[PDB] module {m}"));
                    }
                    msgs.extend(pdb::apply_line_info(db, &info));
                    msgs.extend(pdb::apply_types(db, &info));
                }
                Err(e) => msgs.push(format!("[PDB] parse failed: {e}")),
            },
            None => msgs.push(format!("[PDB] not found: {pdb_path}")),
        }
    }
    msgs
}

fn resolve_pdb_path(db: &Database, pdb_path: &str) -> Option<Vec<u8>> {
    let direct = std::path::Path::new(pdb_path);
    if let Ok(bytes) = std::fs::read(direct) {
        return Some(bytes);
    }
    if let Some(exe) = &db.path {
        if let Some(dir) = exe.parent() {
            let name = direct.file_name()?;
            if let Ok(bytes) = std::fs::read(dir.join(name)) {
                return Some(bytes);
            }
        }
    }
    None
}

/// Parse an external PDB file against a database (CLI `--pdb FILE`).
pub fn apply_pdb_file(db: &mut Database, path: &std::path::Path) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let info = pdb::parse(&bytes)?;
    let mut renamed = 0;
    for (name, addr) in &info.publics {
        if let Some(idx) = db.function_index_exact(*addr) {
            db.functions[idx].name = name.clone();
            renamed += 1;
        }
    }
    let mut msgs = vec![format!(
        "[PDB] {}: {} streams, {} modules, {} publics ({} renamed)",
        path.display(),
        info.streams.len(),
        info.modules.len(),
        info.publics.len(),
        renamed
    )];
    msgs.extend(pdb::apply_line_info(db, &info));
    msgs.extend(pdb::apply_types(db, &info));
    Ok(msgs)
}

/// Full display chain for an inlined subroutine, from the enclosing
/// real subprogram down to the inline itself (`main -> bar -> foo`).
pub(crate) fn inlined_display_name(inl: &dwarf::InlinedFunction) -> String {
    if inl.parent_chain.is_empty() {
        return inl.name.clone();
    }
    let mut chain = inl.parent_chain.clone();
    chain.push(inl.name.clone());
    chain.join(" -> ")
}

/// Resolved `path:line` call site of an inlined subroutine, when known.
pub(crate) fn inlined_call_site(inl: &dwarf::InlinedFunction) -> Option<String> {
    let path = inl.call_path.as_ref()?;
    Some(match inl.call_line {
        Some(line) => format!("{path}:{line}"),
        None => path.clone(),
    })
}
