//! Bounded propagation of RTTI recovery facts into names and types.
//!
//! Recovery passes (`rtti::apply`, `rtti_msvc::apply`, `rtti_delphi::apply`,
//! `rtti_fpc::apply`) create class `LocalType`s, `debug_locals` markers,
//! dispatch sites and data symbols. This pass runs after them at load time:
//!
//! * unnamed function targets of vtable/vftable/VMT slots are renamed to
//!   `<Class>::method_<N>` (published Delphi/FPC names keep their existing
//!   `Class.Method` rename); named symbols are never overwritten;
//! * a synthetic `<Class>_vtable` `LocalType` describes the vtable/vftable
//!   body with `void*`-shaped header fields (Itanium/FPC) and method slots
//!   typed as `void (*)(<Class> *)`; the vtable address is bound to that
//!   type in `Database::data_types`;
//! * the class `_vptr`/`_vmt` field is typed `<Class>_vtable *`.
//!
//! The propagation is deliberately bounded: method signatures/returns are
//! not recovered (the function-pointer slots only carry the provable
//! receiver pointer), slot counts are capped at [`MAX_VTABLE_FIELDS`],
//! class names are used as recovered (no demangling/undname), and no call
//! site is rewritten here. Re-running the pass adds nothing.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::disassembly::rtti::dispatch::{DispatchKind, DispatchSite, collect_dispatch};
use crate::model::{Database, LocalType};

/// Fields per synthetic vtable `LocalType` at most (mirrors the class cap).
const MAX_VTABLE_FIELDS: usize = 64;
/// FPC `TVmt` header slots before `vmtMethodStart` (`rtl/inc/objpash.inc`).
const FPC_HEADER_SLOTS: usize = 12;
/// FPC fixed `TObject` virtuals from `vDestroy` through `vToString`.
const FPC_FIXED_VIRTUAL_SLOTS: usize = 13;

#[derive(Clone, Copy, PartialEq, Eq)]
enum VtableKind {
    Itanium,
    Msvc,
    Delphi,
    Fpc,
}

struct VtableInfo {
    addr: u64,
    class: String,
    kind: VtableKind,
    /// `(field offset from vtable/vftable/VMT base, method ordinal)`.
    methods: Vec<(usize, usize)>,
    size: usize,
}

/// Propagate recovered RTTI metadata into function names and typed globals.
/// Returns `[RTTI]` log lines for actual changes; idempotent.
pub fn apply(db: &mut Database) -> Vec<String> {
    let ptr = pointer_size(db);
    let mut msgs = Vec::new();
    propagate_method_names(db, ptr, &mut msgs);
    propagate_vtable_types(db, ptr, &mut msgs);
    msgs
}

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

fn sanitise_msvc_class(name: &str) -> String {
    let mut s = String::from("vtable__");
    for c in name.chars() {
        s.push(if c.is_ascii_alphanumeric() || c == '_' {
            c
        } else {
            '_'
        });
    }
    s
}

fn vmt_symbol(name: &str) -> String {
    format!(
        "vmt__{}",
        crate::disassembly::rtti::delphi::sanitise_symbol(name)
    )
}

fn cpp_site_slot(site: &DispatchSite, ptr: usize) -> Option<usize> {
    if ptr == 0 || site.slot_offset % ptr as u64 != 0 {
        return None;
    }
    let slot = (site.slot_offset / ptr as u64) as usize;
    match site.kind {
        DispatchKind::ItaniumVtable => slot.checked_sub(2),
        DispatchKind::MsvcVftable => Some(slot),
        _ => None,
    }
}

fn marker_class_name(db: &Database, marker: &str) -> Option<String> {
    for prefix in ["delphi-method:", "fpc-method:"] {
        let Some(rest) = marker.strip_prefix(prefix) else {
            continue;
        };
        let raw = rest.split("+0x").next().unwrap_or(rest);
        if let Some(t) = db.local_types.iter().find(|t| t.name == raw) {
            return Some(t.name.clone());
        }
        let mut best: Option<&str> = None;
        for t in &db.local_types {
            if let Some(after) = raw.strip_prefix(&t.name)
                && after.starts_with('.')
                && best.is_none_or(|b| t.name.len() > b.len())
            {
                best = Some(t.name.as_str());
            }
        }
        if let Some(b) = best {
            return Some(b.to_string());
        }
    }
    None
}

fn is_placeholder(name: &str, addr: u64) -> bool {
    name.is_empty() || name == Database::sub_name(addr)
}

/// Collect names for unnamed method-slot targets across all backends.
fn propagate_method_names(db: &mut Database, ptr: usize, msgs: &mut Vec<String>) {
    // Candidate (`ea`, desired class, desired ordinal) pairs, sorted for
    // deterministic first-wins behavior when a target is shared.
    let mut candidates: Vec<(u64, String, usize)> = Vec::new();
    let sites = collect_dispatch(db);
    for site in &sites {
        if matches!(
            site.kind,
            DispatchKind::ItaniumVtable | DispatchKind::MsvcVftable
        ) && !site.class_name.is_empty()
            && let Some(slot) = cpp_site_slot(site, ptr)
        {
            candidates.push((site.ea, site.class_name.clone(), slot));
        }
    }
    for f in &db.functions {
        for marker in &f.debug_locals {
            if !marker.starts_with("delphi-method:") && !marker.starts_with("fpc-method:") {
                continue;
            }
            let Some(class) = marker_class_name(db, marker) else {
                continue;
            };
            let Some(ty) = db.local_types.iter().find(|t| t.name == class) else {
                continue;
            };
            let addr_field = format!("method_{:X}", f.addr);
            if let Some(field) = ty.fields.iter().find(|f| f.1 == addr_field)
                && ptr > 0
                && field.2 >= ptr
                && field.2 % ptr == 0
            {
                candidates.push((f.addr, class, field.2 / ptr - 1));
            }
        }
    }
    candidates.sort();
    candidates.dedup();

    let mut used: HashSet<String> = db.functions.iter().map(|f| f.name.clone()).collect();
    let mut renamed: HashMap<u64, String> = HashMap::new();
    for (ea, class, slot) in candidates {
        let Some(idx) = db.function_index_exact(ea) else {
            continue;
        };
        let f = &mut db.functions[idx];
        if !is_placeholder(&f.name, f.addr) {
            continue;
        }
        let new_name = format!("{class}::method_{slot}");
        if used.contains(&new_name) {
            continue;
        }
        used.remove(&f.name);
        used.insert(new_name.clone());
        f.name = new_name.clone();
        renamed.insert(ea, new_name.clone());
        msgs.push(format!("[RTTI] named method {new_name} @0x{ea:x}"));
    }

    // Keep explicit dispatch sites and class slot field labels in step
    // with the renamed targets.
    for site in &mut db.dispatch_sites {
        if !site.method_name.is_empty() {
            continue;
        }
        let Some(slot) = cpp_site_slot(site, ptr) else {
            continue;
        };
        let expected = format!("{}::method_{slot}", site.class_name);
        if renamed.get(&site.ea) == Some(&expected) {
            site.method_name = expected;
        }
    }
    for (ea, new_name) in &renamed {
        let slot = new_name.rsplit_once("::method_").and_then(|(class, n)| {
            let slot: usize = n.parse().ok()?;
            Some((class, slot))
        });
        let Some((class, slot)) = slot else {
            continue;
        };
        if let Some(ty) = db.local_types.iter_mut().find(|t| t.name == class) {
            for field in &mut ty.fields {
                if field.1.starts_with(&format!("slot{slot}_")) {
                    field.1 = format!("slot{slot}_{new_name}");
                }
            }
        }
        let _ = ea;
    }
}

fn framework_slots_it(db: &Database, class: &str, ptr: usize) -> (Vec<(usize, usize)>, usize) {
    let mut methods: Vec<(usize, usize)> = Vec::new();
    if let Some(ty) = db.local_types.iter().find(|t| t.name == class) {
        for field in &ty.fields {
            let Some(rest) = field.1.strip_prefix("slot") else {
                continue;
            };
            let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0 || rest.as_bytes().get(digits) != Some(&b'_') {
                continue;
            }
            let Ok(slot) = rest[..digits].parse::<usize>() else {
                continue;
            };
            if field.2 < 2 * ptr {
                continue;
            }
            methods.push((field.2, slot));
        }
    }
    methods.sort();
    methods.dedup();
    let size = methods
        .iter()
        .map(|(off, _)| off.saturating_add(ptr))
        .max()
        .unwrap_or(2 * ptr);
    (methods, size)
}

fn framework_slots_msvc(db: &Database, class: &str, ptr: usize) -> (Vec<(usize, usize)>, usize) {
    let mut methods: Vec<(usize, usize)> = Vec::new();
    for site in collect_dispatch(db) {
        if site.kind == DispatchKind::MsvcVftable
            && site.class_name == class
            && let Some(slot) = cpp_site_slot(&site, ptr)
        {
            methods.push((site.slot_offset as usize, slot));
        }
    }
    methods.sort();
    methods.dedup();
    let size = methods
        .iter()
        .map(|(off, _)| off.saturating_add(ptr))
        .max()
        .unwrap_or(ptr);
    (methods, size)
}

fn framework_slots_vmt(
    db: &Database,
    class: &str,
    ptr: usize,
    fpc: bool,
) -> (Vec<(usize, usize)>, usize) {
    let Some(ty) = db.local_types.iter().find(|t| t.name == class) else {
        return (Vec::new(), ptr);
    };
    let mut methods: Vec<(usize, usize)> = Vec::new();
    for field in &ty.fields {
        let Some(rest) = field.1.strip_prefix("method_") else {
            continue;
        };
        if rest.len() < 4 || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(addr) = u64::from_str_radix(rest, 16) else {
            continue;
        };
        if db.function_index_exact(addr).is_none() || field.2 < ptr || field.2 % ptr != 0 {
            continue;
        }
        let ordinal = field.2 / ptr - 1;
        let offset = if fpc {
            (FPC_HEADER_SLOTS + FPC_FIXED_VIRTUAL_SLOTS + ordinal) * ptr
        } else {
            ordinal * ptr
        };
        methods.push((offset, ordinal));
    }
    methods.sort();
    methods.dedup();
    let size = methods
        .iter()
        .map(|(off, _)| off.saturating_add(ptr))
        .max()
        .unwrap_or(ptr);
    (methods, size)
}

fn propagate_vtable_types(db: &mut Database, ptr: usize, msgs: &mut Vec<String>) {
    let mut vtables: Vec<VtableInfo> = Vec::new();
    let mut seen_addr: HashSet<u64> = HashSet::new();

    // Itanium: the recovery pass names each `_ZTV` at `vtable for <Class>`.
    for (addr, name) in &db.data_symbols {
        let Some(class) = name.strip_prefix("vtable for ") else {
            continue;
        };
        if class.is_empty() || !seen_addr.insert(*addr) {
            continue;
        }
        let (methods, size) = framework_slots_it(db, class, ptr);
        if methods.is_empty() {
            continue;
        }
        vtables.push(VtableInfo {
            addr: *addr,
            class: class.to_string(),
            kind: VtableKind::Itanium,
            methods,
            size,
        });
    }

    // MSVC: recovered vftables get a `vtable__<sanitised>` symbol when
    // unnamed; use dispatch sites for the class list.
    let mut msvc_classes: BTreeSet<String> = BTreeSet::new();
    for site in collect_dispatch(db) {
        if site.kind == DispatchKind::MsvcVftable && !site.class_name.is_empty() {
            msvc_classes.insert(site.class_name);
        }
    }
    for class in msvc_classes {
        let symbol = sanitise_msvc_class(&class);
        let Some(addr) = db
            .data_symbols
            .iter()
            .find(|(_, n)| n == &symbol)
            .map(|(a, _)| *a)
        else {
            continue;
        };
        if !seen_addr.insert(addr) {
            continue;
        }
        let (methods, size) = framework_slots_msvc(db, &class, ptr);
        if methods.is_empty() {
            continue;
        }
        vtables.push(VtableInfo {
            addr,
            class,
            kind: VtableKind::Msvc,
            methods,
            size,
        });
    }

    // Delphi/FPC: class types carry `_vmt`; the recovery pass names the
    // anchor/base in `data_symbols`.
    let vmt_classes: Vec<String> = db
        .local_types
        .iter()
        .filter(|t| t.fields.iter().any(|f| f.1 == "_vmt"))
        .map(|t| t.name.clone())
        .collect();
    for class in vmt_classes {
        let symbol = vmt_symbol(&class);
        let Some(addr) = db
            .data_symbols
            .iter()
            .find(|(_, n)| n == &symbol)
            .map(|(a, _)| *a)
        else {
            continue;
        };
        if !seen_addr.insert(addr) {
            continue;
        }
        let fpc = db.functions.iter().any(|f| {
            f.debug_locals
                .iter()
                .any(|m| m == &format!("fpc-method:{class}"))
        });
        let (methods, size) = framework_slots_vmt(db, &class, ptr, fpc);
        if methods.is_empty() {
            continue;
        }
        vtables.push(VtableInfo {
            addr,
            class,
            kind: if fpc {
                VtableKind::Fpc
            } else {
                VtableKind::Delphi
            },
            methods,
            size,
        });
    }

    vtables.sort_by_key(|v| (v.addr, v.class.clone()));
    for vt in vtables {
        let type_name = format!("{}_vtable", vt.class);
        let method_ptr = format!("void (*)({} *)", vt.class);
        let mut fields: Vec<(String, String, usize)> = Vec::new();
        if vt.kind == VtableKind::Itanium {
            fields.push(("long".to_string(), "offset_to_top".to_string(), 0));
            fields.push(("void*".to_string(), "typeinfo".to_string(), ptr));
        } else if vt.kind == VtableKind::Fpc {
            for (idx, name) in [
                "vInstanceSize",
                "vInstanceSize2",
                "vParentRef",
                "vClassName",
                "vDynamicTable",
                "vMethodTable",
                "vFieldTable",
                "vTypeInfo",
                "vInitTable",
                "vAutoTable",
                "vIntfTable",
                "vMsgStrPtr",
            ]
            .iter()
            .enumerate()
            {
                let ty = if idx < 2 { "long" } else { "void*" };
                fields.push((ty.to_string(), (*name).to_string(), idx * ptr));
            }
        }
        for (offset, ordinal) in &vt.methods {
            if fields.len() >= MAX_VTABLE_FIELDS {
                break;
            }
            let name = format!("method_{ordinal}");
            if !fields.iter().any(|f| f.2 == *offset) {
                fields.push((method_ptr.clone(), name, *offset));
            }
        }

        let created = !db.local_types.iter().any(|t| t.name == type_name);
        if created {
            db.local_types.push(LocalType {
                name: type_name.clone(),
                size: vt.size,
                fields,
            });
            msgs.push(format!(
                "[RTTI] typed vtable for {} @0x{:x} as {}",
                vt.class, vt.addr, type_name
            ));
        }
        if let Some(ty) = db.local_types.iter_mut().find(|t| t.name == vt.class) {
            for field in &mut ty.fields {
                if (field.1 == "_vptr" || field.1 == "_vmt")
                    && (field.0 == "void**" || field.0 == "Pointer")
                {
                    field.0 = format!("{type_name} *");
                }
            }
        }
        if !db
            .data_types
            .iter()
            .any(|(a, t)| *a == vt.addr && t == &type_name)
        {
            db.data_types.push((vt.addr, type_name));
        }
    }
}
