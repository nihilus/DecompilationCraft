//! MSVC RTTI recovery: class/struct/enum names from `type_info`
//! TypeDescriptors, plus CompleteObjectLocator (COL) -> vftable links.
//!
//! Layouts (little-endian MSVC targets), verified against:
//! - LLVM clang `MicrosoftCXXABI.cpp` (`getTypeDescriptorType`:
//!   `rtti.TypeDescriptor = {i8** pVFTable, i8* spare, [N+1 x i8] name}`)
//!   <https://github.com/llvm/llvm-project/blob/main/clang/lib/CodeGen/MicrosoftCXXABI.cpp>
//! - ReverseEngineering.wiki, "Platform:Microsoft Visual C++ ABI/RTTI"
//!   (TypeDescriptor and CompleteObjectLocator field tables)
//!   <https://reverseengineering.wiki/index.php/Platform:Microsoft_Visual_C%2B%2B_ABI/RTTI>
//! - Ghidra `Rtti4Model` / `RTTI4DataType` (COL offsets/signatures)
//!   <https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/MicrosoftCodeAnalyzer/src/main/java/ghidra/app/cmd/data/rtti/Rtti4Model.java>
//!
//! TypeDescriptor (`??_R0...@8`, symbol for `std::type_info` objects):
//! ```text
//! +0x00  ptr   pVFTable   full VA of ??_7type_info@@6B@
//! +ptr   ptr   spare      0 in the file (runtime name cache)
//! +2*ptr char  name[]     ".?AV<class>@@", ".?AU<struct>@@",
//!                         ".?AW4<enum>@@", NUL-terminated
//! ```
//! `ptr` is pointer size, so `name` is at +16 on 64-bit and +8 on 32-bit.
//!
//! RTTICompleteObjectLocator (`??_R4...`, COL; `vftable[-1]` points to it)
//! ```text
//! +0x00  u32   signature        0 = x86 (absolute), 1 = x64/ARM64 (RVAs)
//! +0x04  u32   offset           vfptr offset in the complete object
//! +0x08  u32   cdOffset         constructor-displacement offset
//! +0x0C  u32   pTypeDescriptor  ref to TypeDescriptor (RTTI 0)
//! +0x10  u32   pClassDescriptor ref to ClassHierarchyDescriptor (RTTI 3)
//! +0x14  u32   pSelf            x64 only: RVA of this COL
//! ```
//! Size 20 bytes (x86) / 24 bytes (x64). Refs are absolute VAs on x86
//! and image-base-relative RVAs on x64/ARM64; the slot before a vftable
//! (`vftable[-1]`) is a full pointer to the COL on both.
//!
//! Limitations, honestly:
//! - Pointer size is guessed from `db.isa` containing `"64"` (8-byte
//!   pointers, name at +16) else 4-byte (name at +8). Little-endian only.
//! - `Database` carries no image base, so x64 COL RVAs are resolved by
//!   deriving the base per COL from `pSelf` (`base = col_va - pSelf`)
//!   and demanding that `base + pTypeDescriptor` lands exactly on a
//!   recovered TypeDescriptor and `base + pClassDescriptor` lands on a
//!   dword of 0 (the hierarchy descriptor signature). No base-class
//!   walk: RTTI 1/2/3 records (base descriptors, hierarchy) are not
//!   recovered, so no inheritance fields are emitted.
//! - COLs must fit wholly in one segment. A vftable is associated with
//!   a COL when a pointer-sized slot holding the COL VA sits at a
//!   pointer-aligned address and the first vftable slot points at a
//!   known function or into an executable segment (a 1-slot version
//!   of the run-length checks in radare2/Ghidra-style scanners). Its
//!   entries are then followed consecutively (at most 512) while each
//!   points into an executable segment and is a known function start,
//!   lies inside a known function, or is pointer-aligned (a presumed
//!   function start), stopping at the first non-code value. Entries
//!   matching a function get a `vftable:<Class>+0x<offset>` marker
//!   (the function name is left alone); the class gains one `void*`
//!   `slot<N>` field per matching entry, capped at 64 fields total.
//! - Name cleanup is minimal: strip the prefix and trailing `@`s only.
//!   Namespaces stay in MSVC `@` order (`Duck@zoo` for `zoo::Duck`),
//!   templates stay encoded (`?$vector@...`); no `undname` decoding.
//! - A `.?AV`/`.?AU`/`.?AW4` string is only accepted as a descriptor
//!   name when the preceding header in the same segment is plausible
//!   (`spare == 0` and `pVFTable` is 0 or inside a loaded segment),
//!   the name is printable ASCII ending in `@@`, and NUL-terminated.

use std::collections::{HashMap, HashSet};

use crate::disassembly::rtti::dispatch::{DispatchKind, DispatchSite};

/// Cap on a TypeDescriptor name; longer template encodings are skipped.
const MAX_NAME_BYTES: usize = 2048;
/// Vftable entries followed per validated vftable at most.
const MAX_VFTABLE_ENTRIES: usize = 512;
/// Total `LocalType` fields per class at most (`_vptr` included).
const MAX_LOCAL_TYPE_FIELDS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Class,
    Struct,
    Enum,
}

const SIGNATURES: &[(&str, Kind)] = &[
    (".?AV", Kind::Class),
    (".?AU", Kind::Struct),
    (".?AW4", Kind::Enum),
];

struct Descriptor {
    va: u64,
    kind: Kind,
    cleaned: String,
    raw: String,
}

fn read_le(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| u64::from(b) << (8 * i))
        .sum()
}

fn read_u32_at(db: &crate::model::Database, va: u64) -> Option<u32> {
    read_ptr_at(db, va, 4).map(|v| v as u32)
}

fn read_ptr_at(db: &crate::model::Database, va: u64, ptr_size: usize) -> Option<u64> {
    for seg in &db.segments {
        if va >= seg.addr {
            let off = (va - seg.addr) as usize;
            if off + ptr_size <= seg.data.len() {
                return Some(read_le(&seg.data[off..off + ptr_size]));
            }
        }
    }
    None
}

/// Recover every TypeDescriptor whose name sits behind a plausible header.
fn scan_descriptors(db: &crate::model::Database, ptr_size: usize) -> Vec<Descriptor> {
    let header_len = 2 * ptr_size;
    let mut seen: HashSet<u64> = HashSet::new();
    let mut out = Vec::new();
    for seg in &db.segments {
        for &(prefix, kind) in SIGNATURES {
            let needle = prefix.as_bytes();
            for (off, win) in seg.data.windows(needle.len()).enumerate() {
                if win != needle || off < header_len {
                    continue;
                }
                let name_slice = &seg.data[off..];
                let Some(nul) = name_slice.iter().position(|&b| b == 0) else {
                    continue;
                };
                if nul == 0 || nul > MAX_NAME_BYTES {
                    continue;
                }
                if !name_slice[..nul]
                    .iter()
                    .all(|&b| (0x20..=0x7e).contains(&b))
                {
                    continue;
                }
                let name_va = seg.addr + off as u64;
                let Some(raw) = db.cstr_at(name_va, MAX_NAME_BYTES) else {
                    continue;
                };
                if raw.len() != nul || !raw.ends_with("@@") {
                    continue;
                }
                let hdr = &seg.data[off - header_len..off];
                let vftable = read_le(&hdr[..ptr_size]);
                let spare = read_le(&hdr[ptr_size..header_len]);
                if spare != 0 {
                    continue;
                }
                if vftable != 0 && !db.segments.iter().any(|s| s.contains(vftable)) {
                    continue;
                }
                let cleaned = raw[prefix.len()..].trim_end_matches('@');
                if cleaned.is_empty() {
                    continue;
                }
                let va = name_va - header_len as u64;
                if seen.insert(va) {
                    out.push(Descriptor {
                        va,
                        kind,
                        cleaned: cleaned.to_string(),
                        raw,
                    });
                }
            }
        }
    }
    out.sort_by_key(|d| d.va);
    out
}

/// Map TypeDescriptor VA -> COL VAs. Single pass over 4-aligned dwords:
/// each candidate is read as a COL and its `pTypeDescriptor` resolved
/// (absolute on 32-bit; via the `pSelf`-derived base on 64-bit), then
/// checked against the recovered descriptors and the hierarchy ref.
fn find_cols(
    db: &crate::model::Database,
    descriptors: &[Descriptor],
    is64: bool,
) -> HashMap<u64, Vec<u64>> {
    let td_vas: HashSet<u64> = descriptors.iter().map(|d| d.va).collect();
    let col_size = if is64 { 24usize } else { 20 };
    let want_sig = if is64 { 1u32 } else { 0 };
    let mut by_td: HashMap<u64, Vec<u64>> = HashMap::new();
    for seg in &db.segments {
        if seg.data.len() < col_size {
            continue;
        }
        let mut off = ((4 - seg.addr % 4) % 4) as usize;
        while off + col_size <= seg.data.len() {
            let dword = |rel: usize| {
                u32::from_le_bytes(
                    seg.data[off + rel..off + rel + 4]
                        .try_into()
                        .expect("4-byte COL field"),
                )
            };
            if dword(0) == want_sig {
                let td_field = u64::from(dword(12));
                let chd_field = u64::from(dword(16));
                let col_va = seg.addr + off as u64;
                let resolved = if is64 {
                    let p_self = u64::from(dword(20));
                    col_va
                        .checked_sub(p_self)
                        .and_then(|base| base.checked_add(td_field).map(|td| (td, base)))
                } else {
                    Some((td_field, 0))
                };
                if let Some((td_va, base)) = resolved {
                    if td_vas.contains(&td_va) {
                        let chd_va = if is64 {
                            base.checked_add(chd_field)
                        } else {
                            Some(chd_field)
                        };
                        if let Some(chd_va) = chd_va {
                            if read_u32_at(db, chd_va) == Some(0) {
                                let cols = by_td.entry(td_va).or_default();
                                if !cols.contains(&col_va) {
                                    cols.push(col_va);
                                }
                            }
                        }
                    }
                }
            }
            off += 4;
        }
    }
    by_td
}

/// Vftable VAs whose `[-1]` slot holds `col_va` (full pointer, both
/// architectures) and whose first slot looks like code.
fn find_vtables(
    db: &crate::model::Database,
    col_va: u64,
    ptr_size: usize,
    func_addrs: &HashSet<u64>,
) -> Vec<u64> {
    if ptr_size == 4 && col_va > u64::from(u32::MAX) {
        return Vec::new();
    }
    let full = col_va.to_le_bytes();
    let needle = &full[..ptr_size];
    let mut out = Vec::new();
    for seg in &db.segments {
        if seg.data.len() < ptr_size {
            continue;
        }
        for (off, win) in seg.data.windows(ptr_size).enumerate() {
            if win != needle {
                continue;
            }
            let meta_va = seg.addr + off as u64;
            if meta_va % ptr_size as u64 != 0 {
                continue;
            }
            let vtable_va = meta_va + ptr_size as u64;
            let Some(first) = read_ptr_at(db, vtable_va, ptr_size) else {
                continue;
            };
            let is_code = func_addrs.contains(&first)
                || db
                    .segments
                    .iter()
                    .any(|s| s.executable && s.contains(first));
            if is_code && !out.contains(&vtable_va) {
                out.push(vtable_va);
            }
        }
    }
    out
}

/// Consecutive entry values at `vtable_va`, stopped at the first
/// non-code value: a target must lie in an executable segment and be
/// a known function start, lie inside a known function, or be
/// pointer-aligned (a presumed function start not yet recovered).
fn enumerate_vftable(
    db: &crate::model::Database,
    vtable_va: u64,
    ptr_size: usize,
    func_addrs: &HashSet<u64>,
) -> Vec<u64> {
    let mut out = Vec::new();
    for idx in 0..MAX_VFTABLE_ENTRIES {
        let Some(slot_va) = vtable_va.checked_add(idx as u64 * ptr_size as u64) else {
            break;
        };
        let Some(target) = read_ptr_at(db, slot_va, ptr_size) else {
            break;
        };
        let in_exec = db
            .segments
            .iter()
            .any(|s| s.executable && s.contains(target));
        if !in_exec {
            break;
        }
        let known = func_addrs.contains(&target)
            || db
                .functions
                .iter()
                .any(|f| target >= f.addr && target < f.end);
        if !known && target % ptr_size as u64 != 0 {
            break;
        }
        out.push(target);
    }
    out
}

/// Leaf component of a cleaned MSVC name, for matching demangled
/// function names (`Duck@zoo` -> `Duck`, `?$vector@...` -> `vector`).
/// The LocalType name itself keeps the raw remainder.
fn leaf_name(cleaned: &str) -> &str {
    let leaf = cleaned.split('@').next().unwrap_or(cleaned);
    leaf.strip_prefix("?$").unwrap_or(leaf)
}

fn vtable_symbol(cleaned: &str) -> String {
    let mut s = String::from("vtable__");
    for c in cleaned.chars() {
        s.push(if c.is_ascii_alphanumeric() || c == '_' {
            c
        } else {
            '_'
        });
    }
    s
}

/// Recover MSVC RTTI classes into `db.local_types`, tag member-looking
/// functions, and name and enumerate discovered vftables. Returns log lines.
pub fn apply(db: &mut crate::model::Database) -> Vec<String> {
    let mut msgs = Vec::new();
    // Heuristic pointer size: registry isa ids containing "64"
    // (x86_64, aarch64, ...) use 8-byte pointers; the rest 4-byte.
    let is64 = db.isa.contains("64");
    let ptr_size = if is64 { 8usize } else { 4 };
    let descriptors = scan_descriptors(db, ptr_size);
    if descriptors.is_empty() {
        return msgs;
    }
    let cols_by_td = find_cols(db, &descriptors, is64);
    let func_addrs: HashSet<u64> = db.functions.iter().map(|f| f.addr).collect();
    // Resolve vftables up front: descriptor VA -> [(COL VA, vftable VA)].
    let mut vtable_hits: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    for d in &descriptors {
        if let Some(cols) = cols_by_td.get(&d.va) {
            for &col_va in cols {
                for vtable_va in find_vtables(db, col_va, ptr_size, &func_addrs) {
                    vtable_hits
                        .entry(d.va)
                        .or_default()
                        .push((col_va, vtable_va));
                }
            }
        }
    }

    for d in &descriptors {
        match d.kind {
            Kind::Enum => {
                if !db.local_types.iter().any(|t| t.name == d.cleaned) {
                    db.local_types.push(crate::model::LocalType {
                        name: d.cleaned.clone(),
                        size: 4,
                        fields: vec![("int".to_string(), "_value".to_string(), 0)],
                    });
                }
                msgs.push(format!(
                    "[RTTI-MSVC] recovered enum {} (descriptor @0x{:X})",
                    d.cleaned, d.va
                ));
            }
            Kind::Class | Kind::Struct => {
                if !db.local_types.iter().any(|t| t.name == d.cleaned) {
                    db.local_types.push(crate::model::LocalType {
                        name: d.cleaned.clone(),
                        size: 8,
                        fields: vec![("void**".to_string(), "_vptr".to_string(), 0)],
                    });
                }
                msgs.push(format!(
                    "[RTTI-MSVC] recovered class {} (descriptor @0x{:X})",
                    d.cleaned, d.va
                ));
            }
        }
        // Raw MSVC encoding only differs from the cleaned name for
        // namespaced/template types; log it verbatim there.
        if d.cleaned.contains('@') || d.cleaned.contains("?$") {
            msgs.push(format!(
                "[RTTI-MSVC] raw name \"{}\" (descriptor @0x{:X})",
                d.raw, d.va
            ));
        }
        if let Some(cols) = cols_by_td.get(&d.va) {
            for &col_va in cols {
                msgs.push(format!(
                    "[RTTI-MSVC] COL for {} @0x{:X} (descriptor @0x{:X})",
                    d.cleaned, col_va, d.va
                ));
            }
        }
        if let Some(hits) = vtable_hits.get(&d.va) {
            for &(col_va, vtable_va) in hits {
                let symbol_taken = db.data_symbols.iter().any(|(a, _)| *a == vtable_va);
                if !symbol_taken && db.name_for_addr(vtable_va).is_none() {
                    db.data_symbols.push((vtable_va, vtable_symbol(&d.cleaned)));
                }
                if d.kind == Kind::Enum {
                    msgs.push(format!(
                        "[RTTI-MSVC] vtable for {} @0x{:X} (COL @0x{:X}, descriptor @0x{:X})",
                        d.cleaned, vtable_va, col_va, d.va
                    ));
                    continue;
                }
                let entries = enumerate_vftable(db, vtable_va, ptr_size, &func_addrs);
                let matched: Vec<usize> = entries
                    .iter()
                    .enumerate()
                    .filter(|&(_, entry)| db.function_index_at(*entry).is_some())
                    .map(|(idx, _)| idx)
                    .collect();
                for &idx in &matched {
                    let Some(fidx) = db.function_index_at(entries[idx]) else {
                        continue;
                    };
                    let marker = format!("vftable:{}+0x{:X}", d.cleaned, idx * ptr_size);
                    let method_name = crate::disassembly::rtti::dispatch::method_display_name(
                        &db.functions[fidx].name,
                    );
                    DispatchSite::push_unique(
                        &mut db.dispatch_sites,
                        DispatchSite::new(
                            d.cleaned.clone(),
                            method_name,
                            (idx * ptr_size) as u64,
                            entries[idx],
                            DispatchKind::MsvcVftable,
                            false,
                        ),
                    );
                    let f = &mut db.functions[fidx];
                    if !f.debug_locals.iter().any(|s| s == &marker) {
                        f.debug_locals.push(marker);
                    }
                }
                if let Some(ty) = db.local_types.iter_mut().find(|t| t.name == d.cleaned) {
                    for &idx in &matched {
                        if ty.fields.len() >= MAX_LOCAL_TYPE_FIELDS {
                            break;
                        }
                        let field_name = format!("slot{idx}");
                        if !ty.fields.iter().any(|f| f.1 == field_name) {
                            ty.fields
                                .push(("void*".to_string(), field_name, idx * ptr_size));
                        }
                    }
                }
                // Layout recovery after the slot merge (see
                // `rtti_layout`): slot fields win offset collisions
                // in `register_layout`. No base walk here, so bases=[].
                let method_names: Vec<String> = matched
                    .iter()
                    .filter_map(|&idx| db.function_index_at(entries[idx]))
                    .map(|fidx| db.functions[fidx].name.clone())
                    .collect();
                let leaf = leaf_name(&d.cleaned);
                let ctor_idx = db.functions.iter().position(|f| {
                    let demangled = format!("{leaf}::{leaf}");
                    let demangled_hit = f.name.find(&demangled).is_some_and(|pos| {
                        let rest = &f.name[pos + demangled.len()..];
                        rest.is_empty() || rest.starts_with('(')
                    });
                    demangled_hit
                        || f.name.contains(&format!("?0{leaf}@"))
                        || f.name.contains(&format!("?0{}@", d.cleaned))
                });
                let layout = {
                    let ctor = ctor_idx.map(|idx| db.functions[idx].instructions.as_slice());
                    crate::disassembly::rtti::layout::layout_for_class(
                        &d.cleaned,
                        &[],
                        entries.len(),
                        &method_names,
                        ctor,
                        ptr_size,
                    )
                };
                crate::disassembly::rtti::layout::register_layout(db, &layout);
                msgs.push(format!(
                    "[RTTI-MSVC] layout for {}: {} bytes, {} fields",
                    d.cleaned,
                    layout.size,
                    layout.fields.len()
                ));
                msgs.push(format!(
                    "[RTTI-MSVC] vftable for {} @0x{:X}: {} methods (COL @0x{:X}, descriptor @0x{:X})",
                    d.cleaned,
                    vtable_va,
                    entries.len(),
                    col_va,
                    d.va
                ));
            }
        }
    }

    // Tag functions whose name mentions the class (members, ctors).
    // Enums have no methods, so they are skipped here.
    for d in &descriptors {
        if d.kind == Kind::Enum {
            continue;
        }
        let marker = format!("rtti-class:{}", d.cleaned);
        let leaf = leaf_name(&d.cleaned);
        for f in db.functions.iter_mut() {
            let matches = f.name.contains(&d.cleaned)
                || (!leaf.is_empty() && leaf != d.cleaned && f.name.contains(leaf));
            if matches && !f.debug_locals.iter().any(|s| s == &marker) {
                f.debug_locals.push(marker.clone());
            }
        }
    }
    msgs
}
