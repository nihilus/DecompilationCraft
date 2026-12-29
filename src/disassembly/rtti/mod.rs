//! Itanium C++ RTTI recovery: turn `_ZTI`/`_ZTV`/`_ZTS` typeinfo objects
//! into `LocalType` entries and `[RTTI]` log lines.
//!
//! Layouts (LP64 shown; pointer size/endianness are inferred from
//! `db.isa`/`db.arch`, defaulting to 8-byte little-endian words):
//!
//! * Itanium C++ ABI, section 2.9.4 "RTTI Layout"
//!   (https://itanium-cxx-abi.github.io/cxx-abi/abi): `std::type_info`
//!   is a vptr plus `const char *__type_name` pointing at the mangled
//!   type name without `_Z` (e.g. `"3Foo"`, `"St9exception"`, `"N...E"`).
//!   `abi::__class_type_info` adds nothing; `abi::__si_class_type_info`
//!   (single public non-virtual base at offset 0) adds
//!   `const __class_type_info *__base_type`. Hence word 0 = typeinfo-class
//!   vtable address point, word 1 = name pointer, word 2 (si only) =
//!   base-class typeinfo pointer, at offsets 0, 8, 16 on LP64.
//! * llvm-project `libcxxabi/src/private_typeinfo.h`:
//!   `class __si_class_type_info : public __class_type_info {
//!   const __class_type_info* __base_type; };` (same layout).
//! * Itanium ABI section 5.1.4.1 <special-name>: `TV`/`TI`/`TS` prefixed
//!   to the type encoding give the `_ZTV` (vtable), `_ZTI` (typeinfo)
//!   and `_ZTS` (typeinfo name) symbols.
//!
//! Vtable bodies at each `_ZTV` symbol are parsed as: word 0 is the
//! offset-to-top (`i64`, usually 0), word 1 points at the `_ZTI`
//! object (class name resolved as above), and words 2.. are method
//! pointers. Slots are followed until the next known symbol or
//! function-start boundary, 256 entries, or a pointer outside every
//! executable segment and function start. Known function starts get
//! a `vtable:<Class>+0x<offset>` marker (offset from the vtable
//! base); the class `LocalType` gains one `void*` field per slot at
//! that offset, capped at 64 fields total with `_vptr` first.
//!
//! `__vmi_class_type_info` (multiple/virtual bases) is not decoded: its
//! word 2 is a packed `__flags`/`__base_count` pair, which the base
//! heuristic below rejects because it does not parse as a typeinfo.

pub mod delphi;
pub mod dispatch;
pub mod fpc;
pub mod layout;
pub mod msvc;
pub mod propagate;

use std::collections::{HashMap, HashSet};

use crate::model::{Database, LocalType};
use dispatch::{DispatchKind, DispatchSite};

/// Method slots followed per vtable body at most.
const MAX_VTABLE_METHODS: usize = 256;
/// Total `LocalType` fields per class at most (`_vptr` included).
const MAX_LOCAL_TYPE_FIELDS: usize = 64;

/// One recovered class: typeinfo address, optional single-inheritance
/// base (address and, when resolvable, name) and vtable address.
struct ClassInfo {
    name: String,
    typeinfo_addr: u64,
    base_addr: Option<u64>,
    base_name: Option<String>,
    vtable_addr: Option<u64>,
}

/// Apply RTTI recovery to `db`, returning `[RTTI]` log lines. Recovered
/// classes (and resolvable bases) are added to `db.local_types` as
/// `LocalType { size: 8, fields: [("void**", "_vptr", 0)] }`, deduplicated
/// by name; each `_ZTV` body then adds slot fields and markers (see
/// module docs). Idempotent: a second run adds no types, fields,
/// markers or symbols and logs again.
pub fn apply(db: &mut Database) -> Vec<String> {
    let ptr = pointer_size(db);
    let be = is_big_endian(db);

    let ti_syms = collect_symbols(db, "ZTI");
    let tv_syms = collect_symbols(db, "ZTV");
    let ts_syms = collect_symbols(db, "ZTS");

    // _ZTS symbol address -> decoded class name (the typeinfo name
    // string itself, read via cstr_at, suffix as fallback).
    let mut ts_names: HashMap<u64, String> = HashMap::new();
    for (addr, name) in &ts_syms {
        let decoded = db
            .cstr_at(*addr, 512)
            .and_then(|s| decode_class_name(&s))
            .or_else(|| kind_suffix(name, "ZTS").and_then(decode_class_name));
        if let Some(n) = decoded {
            ts_names.insert(*addr, n);
        }
    }

    let ti_suffix_by_addr: HashMap<u64, String> = ti_syms
        .iter()
        .filter_map(|(addr, name)| kind_suffix(name, "ZTI").map(|s| (*addr, s.to_string())))
        .collect();

    let mut classes: Vec<ClassInfo> = Vec::new();
    for (addr, sym) in &ti_syms {
        let suffix = kind_suffix(sym, "ZTI").unwrap_or("");
        let Some(name) = typeinfo_name_at(db, *addr, ptr, be, &ts_names, &ti_suffix_by_addr)
            .or_else(|| decode_class_name(suffix))
        else {
            continue;
        };
        // Word 2 is __base_type for __si_class_type_info. Accept it as a
        // base only when it resolves to a plausible typeinfo name (a
        // known _ZTI/_ZTS target, or a struct whose word 1 points at a
        // decodable name string); junk/flags values are rejected.
        let base_addr = word_at(db, *addr, 2, ptr, be).filter(|&b| b != 0 && b != *addr);
        let base_name =
            base_addr.and_then(|b| typeinfo_name_at(db, b, ptr, be, &ts_names, &ti_suffix_by_addr));
        let base_addr = if base_name.is_some() { base_addr } else { None };
        let vtable_addr = find_vtable(&tv_syms, suffix, &name);
        classes.push(ClassInfo {
            name,
            typeinfo_addr: *addr,
            base_addr,
            base_name,
            vtable_addr,
        });
    }
    classes.sort_by_key(|c| c.typeinfo_addr);
    classes.dedup_by(|a, b| a.typeinfo_addr == b.typeinfo_addr && a.name == b.name);

    // Known class names for the function-name propagation pass: every
    // recovered class plus every name-only _ZTS candidate.
    let mut known: Vec<String> = classes.iter().map(|c| c.name.clone()).collect();
    for n in ts_names.values() {
        if !known.contains(n) {
            known.push(n.clone());
        }
    }
    let mentioned: Vec<String> = known
        .iter()
        .filter(|name| function_mentions(db, name))
        .cloned()
        .collect();

    let mut msgs = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for c in &classes {
        if let Some(base) = &c.base_name {
            ensure_local_type(db, base);
            seen.insert(base.clone());
        }
        ensure_local_type(db, &c.name);
        seen.insert(c.name.clone());
        let base_disp = match (&c.base_name, c.base_addr) {
            (Some(n), _) => n.clone(),
            (None, Some(a)) => format!("@0x{a:x}"),
            (None, None) => "-".to_string(),
        };
        let vtable_disp = match c.vtable_addr {
            Some(a) => format!("0x{a:x}"),
            None => "-".to_string(),
        };
        msgs.push(format!(
            "[RTTI] recovered class {} (typeinfo @0x{:x}, base {}, vtable {})",
            c.name, c.typeinfo_addr, base_disp, vtable_disp
        ));
    }
    // Classes named only by a _ZTS symbol/string, corroborated by a
    // method name (`Foo::bar(...)` demangled, or the raw mangled name
    // containing the class name).
    for name in &mentioned {
        if ensure_local_type(db, name) {
            seen.insert(name.clone());
        }
    }

    // Stripped binaries keep no _ZTI symbols, but the _ZTS/_ZTI/_ZTV
    // names may still sit in the string table. Recover the class name
    // from those strings alone.
    let strings: Vec<(u64, String)> = db
        .strings
        .iter()
        .map(|s| (s.addr, s.text.clone()))
        .collect();
    for (addr, text) in &strings {
        let suffix = kind_suffix(text, "ZTS")
            .or_else(|| kind_suffix(text, "ZTI"))
            .or_else(|| kind_suffix(text, "ZTV"));
        let Some(suffix) = suffix else { continue };
        let Some(name) = decode_class_name(suffix) else {
            continue;
        };
        if seen.insert(name.clone()) {
            ensure_local_type(db, &name);
            msgs.push(format!("[RTTI] (stripped) class name {name} (@0x{addr:x})"));
        }
    }

    // Vtable bodies: for each `_ZTV` symbol parse offset-to-top, the
    // RTTI pointer and the method slots that follow. A slot run ends
    // at the next known symbol/function-start boundary, after
    // MAX_VTABLE_METHODS entries, or at a pointer that is neither a
    // known function start nor inside an executable segment.
    let mut boundaries: Vec<u64> = Vec::new();
    for (addr, _) in &db.data_symbols {
        boundaries.push(*addr);
    }
    for f in &db.functions {
        boundaries.push(f.addr);
    }
    for imp in &db.imports {
        if let Some(addr) = imp.addr {
            boundaries.push(addr);
        }
    }
    boundaries.sort_unstable();
    boundaries.dedup();

    let mut seen_vtables: HashSet<u64> = HashSet::new();
    for (vt_addr, vt_sym) in &tv_syms {
        if !seen_vtables.insert(*vt_addr) {
            continue;
        }
        // Word 0 is offset-to-top as i64; only its presence is
        // required (a secondary vtable legitimately carries nonzero).
        let Some(offset_to_top) = word_at(db, *vt_addr, 0, ptr, be).map(|w| {
            if ptr == 4 {
                (w as u32 as i32) as i64
            } else {
                w as i64
            }
        }) else {
            continue;
        };
        let _ = offset_to_top;
        let Some(class_name) = word_at(db, *vt_addr, 1, ptr, be)
            .filter(|&p| p != 0)
            .and_then(|p| typeinfo_name_at(db, p, ptr, be, &ts_names, &ti_suffix_by_addr))
            .or_else(|| kind_suffix(vt_sym, "ZTV").and_then(decode_class_name))
            .or_else(|| {
                classes
                    .iter()
                    .find(|c| c.vtable_addr == Some(*vt_addr))
                    .map(|c| c.name.clone())
            })
        else {
            continue;
        };
        let limit = boundaries
            .iter()
            .copied()
            .filter(|&b| b > *vt_addr)
            .min()
            .unwrap_or(u64::MAX);
        let mut methods: Vec<u64> = Vec::new();
        for slot in 0..MAX_VTABLE_METHODS {
            let Some(slot_addr) = vt_addr.checked_add((slot as u64 + 2) * ptr as u64) else {
                break;
            };
            if slot_addr >= limit {
                break;
            }
            let Some(target) = word_at(db, slot_addr, 0, ptr, be) else {
                break;
            };
            let known_fn = db.function_index_exact(target).is_some();
            let in_exec = db
                .segments
                .iter()
                .any(|s| s.executable && s.contains(target));
            if !known_fn && !in_exec {
                break;
            }
            methods.push(target);
        }

        // Precompute labels and marker targets before mutating `db`.
        // A known function keeps its name as-is: demangling of any
        // `_ZN` symbol at the same address already happened at load,
        // so a `sub_*` name is left untouched here.
        let mut slot_fields: Vec<(String, String, usize)> = Vec::new();
        let mut marker_targets: Vec<(usize, String)> = Vec::new();
        let mut dispatch_sites: Vec<DispatchSite> = Vec::new();
        for (slot, &target) in methods.iter().enumerate() {
            let offset = (slot + 2) * ptr;
            let label = match db.function_index_exact(target) {
                Some(idx) => {
                    marker_targets.push((idx, format!("vtable:{class_name}+0x{offset:x}")));
                    dispatch_sites.push(DispatchSite::new(
                        class_name.clone(),
                        dispatch::method_display_name(&db.functions[idx].name),
                        offset as u64,
                        target,
                        DispatchKind::ItaniumVtable,
                        false,
                    ));
                    let name = &db.functions[idx].name;
                    if name.is_empty() {
                        format!("0x{target:x}")
                    } else {
                        name.clone()
                    }
                }
                None => format!("0x{target:x}"),
            };
            slot_fields.push(("void*".to_string(), format!("slot{slot}_{label}"), offset));
        }

        ensure_local_type(db, &class_name);
        for site in dispatch_sites {
            DispatchSite::push_unique(&mut db.dispatch_sites, site);
        }
        for (idx, marker) in &marker_targets {
            if !db.functions[*idx].debug_locals.iter().any(|s| s == marker) {
                db.functions[*idx].debug_locals.push(marker.clone());
            }
        }
        if let Some(ty) = db.local_types.iter_mut().find(|t| t.name == class_name) {
            for field in slot_fields {
                if ty.fields.len() >= MAX_LOCAL_TYPE_FIELDS {
                    break;
                }
                if !ty.fields.iter().any(|f| f.1 == field.1 && f.2 == field.2) {
                    ty.fields.push(field);
                }
            }
        }
        // Layout recovery after the slot merge: slot fields win
        // offset collisions in `register_layout`, so ctor fields at
        // slot offsets are suppressed (see `rtti_layout` docs).
        let method_names: Vec<String> = methods
            .iter()
            .map(|&target| match db.function_index_exact(target) {
                Some(idx) if !db.functions[idx].name.is_empty() => db.functions[idx].name.clone(),
                _ => format!("0x{target:x}"),
            })
            .collect();
        let bases: Vec<crate::disassembly::rtti::layout::BaseClassInfo> = classes
            .iter()
            .find(|c| c.name == class_name)
            .and_then(|c| c.base_name.as_ref())
            .map(|base_name| {
                let size = db
                    .local_types
                    .iter()
                    .find(|t| &t.name == base_name)
                    .map(|t| t.size)
                    .unwrap_or(ptr);
                crate::disassembly::rtti::layout::BaseClassInfo::new(base_name, 0, size)
            })
            .into_iter()
            .collect();
        let leaf = class_name.rsplit("::").next().unwrap_or(&class_name);
        let leaf = leaf.split('<').next().unwrap_or(leaf);
        let ctor_prefix = format!("{class_name}::{leaf}");
        let ctor_idx = db.functions.iter().position(|f| {
            f.name
                .strip_prefix(&ctor_prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('('))
        });
        let layout = {
            let ctor = ctor_idx.map(|idx| db.functions[idx].instructions.as_slice());
            crate::disassembly::rtti::layout::layout_for_class(
                &class_name,
                &bases,
                methods.len(),
                &method_names,
                ctor,
                ptr,
            )
        };
        crate::disassembly::rtti::layout::register_layout(db, &layout);
        msgs.push(format!(
            "[RTTI] layout for {class_name}: {} bytes, {} fields",
            layout.size,
            layout.fields.len()
        ));
        let vtable_label = format!("vtable for {class_name}");
        if !db
            .data_symbols
            .iter()
            .any(|(a, n)| *a == *vt_addr && *n == vtable_label)
        {
            db.data_symbols.push((*vt_addr, vtable_label));
        }
        msgs.push(format!(
            "[RTTI] vtable for {class_name} @0x{vt_addr:x}: {} methods",
            methods.len()
        ));
    }

    msgs
}

/// Alias for [`apply`]: recover RTTI classes into `db.local_types`.
pub fn recover(db: &mut Database) -> Vec<String> {
    apply(db)
}

fn ensure_local_type(db: &mut Database, name: &str) -> bool {
    if db.local_types.iter().any(|t| t.name == name) {
        return false;
    }
    db.local_types.push(LocalType {
        name: name.to_string(),
        size: 8,
        fields: vec![("void**".to_string(), "_vptr".to_string(), 0)],
    });
    true
}

/// Pointer size from the ISA id, defaulting to LP64 (8).
fn pointer_size(db: &Database) -> usize {
    let isa = db.isa.to_lowercase();
    if isa.contains("64")
        || matches!(
            isa.as_str(),
            "x86_64" | "aarch64" | "aarch64be" | "alpha" | "ia64" | "s390x"
        )
    {
        return 8;
    }
    if isa.contains("32")
        || matches!(
            isa.as_str(),
            "i386"
                | "aarch32"
                | "aarch32be"
                | "rv32"
                | "ppc32"
                | "ppc32le"
                | "ppc"
                | "mips"
                | "mipsel"
                | "mipsbe"
                | "micromips"
                | "micromipsbe"
                | "mips16"
                | "mips16be"
                | "sparc"
                | "sparc32"
                | "sh4"
                | "arc"
                | "avr8"
                | "xtensa"
                | "hppa"
                | "mc68k"
        )
    {
        return 4;
    }
    8
}

fn is_big_endian(db: &Database) -> bool {
    let isa = db.isa.to_lowercase();
    let arch = db.arch.to_lowercase();
    matches!(
        isa.as_str(),
        "mipsbe"
            | "aarch64be"
            | "aarch32be"
            | "micromipsbe"
            | "mips16be"
            | "ppc32"
            | "ppc64"
            | "s390x"
            | "hppa"
            | "mc68k"
            | "sparc"
            | "sparc32"
            | "sparc64"
    ) || isa.ends_with("be")
        || arch.contains("big-endian")
        || arch.contains("big endian")
}

/// Bounds-checked pointer-sized word at `addr`, via `db.bytes_at`
/// (a short read at a segment end yields `None`).
fn read_word(db: &Database, addr: u64, ptr: usize, be: bool) -> Option<u64> {
    let bytes = db.bytes_at(addr, ptr);
    if bytes.len() < ptr {
        return None;
    }
    if ptr == 4 {
        let arr: [u8; 4] = bytes[..4].try_into().ok()?;
        Some(if be {
            u32::from_be_bytes(arr) as u64
        } else {
            u32::from_le_bytes(arr) as u64
        })
    } else {
        let arr: [u8; 8] = bytes[..8].try_into().ok()?;
        Some(if be {
            u64::from_be_bytes(arr)
        } else {
            u64::from_le_bytes(arr)
        })
    }
}

fn word_at(db: &Database, base: u64, idx: u64, ptr: usize, be: bool) -> Option<u64> {
    read_word(db, base.checked_add(idx * ptr as u64)?, ptr, be)
}

/// Class name for the typeinfo object at `ti_addr`: word 1 is the
/// `__type_name` pointer; fall back to a `_ZTS` symbol at that pointer,
/// then to the `_ZTI` symbol suffix naming this address.
fn typeinfo_name_at(
    db: &Database,
    ti_addr: u64,
    ptr: usize,
    be: bool,
    ts_names: &HashMap<u64, String>,
    ti_suffix_by_addr: &HashMap<u64, String>,
) -> Option<String> {
    if let Some(name_ptr) = word_at(db, ti_addr, 1, ptr, be) {
        if let Some(raw) = db.cstr_at(name_ptr, 512) {
            if let Some(n) = decode_class_name(&raw) {
                return Some(n);
            }
        }
        if let Some(n) = ts_names.get(&name_ptr) {
            return Some(n.clone());
        }
    }
    ti_suffix_by_addr
        .get(&ti_addr)
        .and_then(|suffix| decode_class_name(suffix))
}

/// Strip a `_ZTI`/`_ZTV`/`_ZTS` kind prefix (tolerating a Mach-O style
/// extra leading underscore) and return the type-encoding suffix.
fn kind_suffix<'a>(name: &'a str, kind: &str) -> Option<&'a str> {
    name.trim_start_matches('_').strip_prefix(kind)
}

/// All (addr, name) pairs whose name carries the given special-name
/// kind, from data symbols, functions and imports (with an address),
/// sorted and deduplicated.
fn collect_symbols(db: &Database, kind: &str) -> Vec<(u64, String)> {
    let mut out: Vec<(u64, String)> = Vec::new();
    for (addr, name) in &db.data_symbols {
        if kind_suffix(name, kind).is_some() {
            out.push((*addr, name.clone()));
        }
    }
    for f in &db.functions {
        if kind_suffix(&f.name, kind).is_some() {
            out.push((f.addr, f.name.clone()));
        }
    }
    for imp in &db.imports {
        if let Some(addr) = imp.addr {
            if kind_suffix(&imp.name, kind).is_some() {
                out.push((addr, imp.name.clone()));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Vtable for a class: exact `_ZTV` suffix match first, then demangled
/// equality, then a loose last-component match.
fn find_vtable(tv_syms: &[(u64, String)], ti_suffix: &str, class: &str) -> Option<u64> {
    for (addr, name) in tv_syms {
        if kind_suffix(name, "ZTV") == Some(ti_suffix) {
            return Some(*addr);
        }
    }
    for (addr, name) in tv_syms {
        let decoded = kind_suffix(name, "ZTV").and_then(decode_class_name);
        if decoded.as_deref() == Some(class) {
            return Some(*addr);
        }
    }
    let last = class.rsplit("::").next().unwrap_or(class);
    for (addr, name) in tv_syms {
        let decoded = kind_suffix(name, "ZTV").and_then(decode_class_name);
        if let Some(d) = decoded {
            if d.rsplit("::").next() == Some(last) {
                return Some(*addr);
            }
        }
    }
    None
}

/// Does any function name (raw or demangled) mention `class` as a
/// qualifier or exact name?
fn function_mentions(db: &Database, class: &str) -> bool {
    let last = class.rsplit("::").next().unwrap_or(class);
    db.functions.iter().any(|f| {
        let raw = &f.name;
        let dem = crate::symbols::demangle::demangle(raw);
        dem.contains(class)
            || raw.contains(class)
            || dem.starts_with(&format!("{last}::"))
            || dem.contains(&format!("::{last}::"))
            || dem.contains(&format!("::{last}("))
    })
}

/// Decode an Itanium type encoding (the `_ZTS` string contents, or the
/// suffix of a `_ZTI`/`_ZTV`/`_ZTS` symbol) to a class name. Builtin,
/// pointer/reference/member and runtime-machinery typeinfos are not
/// classes and yield `None`.
fn decode_class_name(raw: &str) -> Option<String> {
    let mut enc = raw.trim().trim_start_matches('_');
    for kind in ["ZTS", "ZTI", "ZTV"] {
        if let Some(rest) = enc.strip_prefix(kind) {
            enc = rest;
            break;
        }
    }
    if let Some(rest) = enc.strip_prefix('Z') {
        enc = rest;
    }
    if enc.is_empty() {
        return None;
    }
    // Pointer/reference/member/function/array typeinfos are not classes.
    if enc.starts_with(['P', 'R', 'O', 'M', 'F', 'A']) {
        return None;
    }
    let decoded = decode_via_demangle(enc).or_else(|| decode_manual(enc))?;
    if is_plausible_class(&decoded) {
        Some(decoded)
    } else {
        None
    }
}

fn decode_via_demangle(enc: &str) -> Option<String> {
    let synth = format!("_Z{enc}");
    let d = crate::symbols::demangle::demangle(&synth);
    if d == synth || d.starts_with("_Z") {
        return None;
    }
    // The demangler prints a function-shaped "_Z<type>()" for a bare
    // type encoding; cut the parameter list.
    let cut = match d.find('(') {
        Some(i) => &d[..i],
        None => &d,
    }
    .trim();
    if cut.is_empty() {
        None
    } else {
        Some(cut.to_string())
    }
}

fn take_len_prefix(s: &str) -> Option<(String, &str)> {
    let digits = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let n: usize = s[..digits].parse().ok()?;
    let rest = &s[digits..];
    let name: String = rest.chars().take(n).collect();
    if name.chars().count() != n {
        return None;
    }
    let byte_len = name.len();
    Some((name, &rest[byte_len..]))
}

/// Fallbacks the small demangler does not cover: bare `<len><name>`
/// (template arguments dropped), `N...E` nested names, `St`/`S?`
/// substitutions and builtin type codes.
fn decode_manual(enc: &str) -> Option<String> {
    match enc {
        "Sd" => return Some("std::iostream".to_string()),
        "Si" => return Some("std::istream".to_string()),
        "So" => return Some("std::ostream".to_string()),
        "Ss" => return Some("std::string".to_string()),
        _ => {}
    }
    if let Some(rest) = enc.strip_prefix('K') {
        return decode_manual(rest);
    }
    if let Some(rest) = enc.strip_prefix("St") {
        let (name, _) = take_len_prefix(rest)?;
        return Some(format!("std::{name}"));
    }
    if let Some(mut s) = enc.strip_prefix('N') {
        let mut parts: Vec<String> = Vec::new();
        loop {
            if s.starts_with('E') {
                break;
            }
            if s.is_empty() {
                break;
            }
            if let Some(r) = s.strip_prefix("St") {
                parts.push("std".to_string());
                s = r;
                continue;
            }
            let (name, r) = take_len_prefix(s)?;
            parts.push(name);
            s = r;
        }
        if parts.is_empty() {
            return None;
        }
        return Some(parts.join("::"));
    }
    if enc.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        let (name, _) = take_len_prefix(enc)?;
        return Some(name);
    }
    let builtin = match enc {
        "v" => "void",
        "w" => "wchar_t",
        "b" => "bool",
        "c" => "char",
        "a" => "signed char",
        "h" => "unsigned char",
        "s" => "short",
        "t" => "unsigned short",
        "i" => "int",
        "j" => "unsigned int",
        "l" => "long",
        "m" => "unsigned long",
        "x" => "long long",
        "y" => "unsigned long long",
        "f" => "float",
        "d" => "double",
        "e" => "__float128",
        _ => return None,
    };
    Some(builtin.to_string())
}

fn is_plausible_class(name: &str) -> bool {
    const BUILTINS: &[&str] = &[
        "void",
        "bool",
        "char",
        "signed char",
        "unsigned char",
        "short",
        "unsigned short",
        "int",
        "unsigned int",
        "long",
        "unsigned long",
        "long long",
        "unsigned long long",
        "float",
        "double",
        "__float128",
        "wchar_t",
    ];
    if name.is_empty() || BUILTINS.contains(&name) {
        return false;
    }
    // The C++ runtime's own typeinfo classes are machinery, not user
    // classes recovered from this binary's hierarchy.
    if name.contains("__cxxabiv1")
        || name.contains("__class_type_info")
        || name.contains("__si_class_type_info")
        || name.contains("__vmi_class_type_info")
        || name.contains("__fundamental_type_info")
        || name.contains("__pointer_type_info")
        || name.contains("__enum_type_info")
    {
        return false;
    }
    if name.contains('*') || name.contains('&') {
        return false;
    }
    let first = name.chars().next().unwrap();
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '<' | '>' | ',' | ' ' | '.'))
}
