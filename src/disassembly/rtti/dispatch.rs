//! Unified virtual-dispatch / method-slot model across C++ and Objective-C
//! ABIs.
//!
//! Every indirect method binding is a [`DispatchSite`]: a class, a method
//! name, a slot offset (byte offset from the vtable/vftable base for C++, or
//! from `method_list_t` for Objective-C), the resolved method address, a
//! [`DispatchKind`] and whether it is a class (static/metaclass) method.
//!
//! The explicit `Database::dispatch_sites` vector is populated by:
//! * `rtti::apply` (`_ZTV` bodies -> [`DispatchKind::ItaniumVtable`]),
//! * `rtti_msvc::apply` (COL vftables -> [`DispatchKind::MsvcVftable`]),
//! * `formats::macho` (`class_ro_t` / metaclass `method_list_t` ->
//!   [`DispatchKind::ObjcInstanceMethodList`] and
//!   [`DispatchKind::ObjcClassMethodList`]).
//!
//! [`collect_dispatch`] merges those explicit sites with the older
//! `debug_locals` markers (`vtable:` / `vftable:`) and `data_symbols`
//! (`-[Class sel]` / `+[Class sel]`), so databases loaded from older project
//! files or built by other producers still expose dispatch sites without
//! re-running RTTI recovery. Annotations are produced only by
//! [`DispatchIndex::annotation`], on exact EA or exact slot-offset matches.

use std::collections::HashMap;

use crate::model::{Database, Function, InstrKind, Instruction};

/// Virtual-dispatch table family a method slot came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DispatchKind {
    ItaniumVtable,
    MsvcVftable,
    ObjcClassMethodList,
    ObjcInstanceMethodList,
}

impl DispatchKind {
    /// Stable tag used in `.dcproj` `dispatch` lines.
    pub fn as_str(self) -> &'static str {
        match self {
            DispatchKind::ItaniumVtable => "itanium",
            DispatchKind::MsvcVftable => "msvc",
            DispatchKind::ObjcClassMethodList => "objc_class",
            DispatchKind::ObjcInstanceMethodList => "objc_instance",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "itanium" => Some(DispatchKind::ItaniumVtable),
            "msvc" => Some(DispatchKind::MsvcVftable),
            "objc_class" => Some(DispatchKind::ObjcClassMethodList),
            "objc_instance" => Some(DispatchKind::ObjcInstanceMethodList),
            _ => None,
        }
    }

    pub fn is_objc(self) -> bool {
        matches!(
            self,
            DispatchKind::ObjcClassMethodList | DispatchKind::ObjcInstanceMethodList
        )
    }
}

/// One recovered virtual method binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchSite {
    pub class_name: String,
    /// Demangled C++ method name, or the Objective-C selector. Empty when
    /// the target function has no recovered name.
    pub method_name: String,
    /// Byte offset of this slot from the vtable/vftable base (C++) or of
    /// the `method_t` entry from `method_list_t` (Objective-C).
    pub slot_offset: u64,
    /// Address of the method implementation pointed to by this slot.
    pub ea: u64,
    pub kind: DispatchKind,
    /// `true` for Objective-C metaclass methods.
    pub is_class_method: bool,
}

impl DispatchSite {
    pub fn new(
        class_name: String,
        method_name: String,
        slot_offset: u64,
        ea: u64,
        kind: DispatchKind,
        is_class_method: bool,
    ) -> Self {
        Self {
            class_name,
            method_name,
            slot_offset,
            ea,
            kind,
            is_class_method,
        }
    }

    /// Append this site to `sites` unless an identical binding is present.
    pub fn push_unique(sites: &mut Vec<Self>, site: Self) {
        if !sites.iter().any(|s| {
            s.class_name == site.class_name
                && s.ea == site.ea
                && s.slot_offset == site.slot_offset
                && s.kind == site.kind
                && s.is_class_method == site.is_class_method
        }) {
            sites.push(site);
        }
    }
}

/// Merge explicit `db.dispatch_sites` with facts already available in
/// `debug_locals` markers and `data_symbols`, in deterministic order.
/// Idempotent and read-only.
pub fn collect_dispatch(db: &Database) -> Vec<DispatchSite> {
    let mut sites = db.dispatch_sites.clone();
    for f in &db.functions {
        let method_name = method_display_name(&f.name);
        for local in &f.debug_locals {
            if let Some(rest) = local.strip_prefix("vtable:") {
                if let Some((class_name, slot_offset)) = parse_marker_offset(rest) {
                    let site = DispatchSite::new(
                        class_name,
                        method_name.clone(),
                        slot_offset,
                        f.addr,
                        DispatchKind::ItaniumVtable,
                        false,
                    );
                    push_unless_explicit(&mut sites, site);
                }
            } else if let Some(rest) = local.strip_prefix("vftable:") {
                if let Some((class_name, slot_offset)) = parse_marker_offset(rest) {
                    let site = DispatchSite::new(
                        class_name,
                        method_name.clone(),
                        slot_offset,
                        f.addr,
                        DispatchKind::MsvcVftable,
                        false,
                    );
                    push_unless_explicit(&mut sites, site);
                }
            }
        }
    }
    for (addr, name) in &db.data_symbols {
        if let Some((is_class_method, class_name, selector)) = parse_objc_display(name) {
            let kind = if is_class_method {
                DispatchKind::ObjcClassMethodList
            } else {
                DispatchKind::ObjcInstanceMethodList
            };
            let site = DispatchSite::new(class_name, selector, 0, *addr, kind, is_class_method);
            push_unless_explicit(&mut sites, site);
        }
    }
    sites.sort_by(|a, b| {
        a.ea.cmp(&b.ea)
            .then(a.class_name.cmp(&b.class_name))
            .then(a.slot_offset.cmp(&b.slot_offset))
            .then(a.kind.as_str().cmp(b.kind.as_str()))
    });
    sites
}

/// Parse `<Class>+0x<offset>` from a `vtable:`/`vftable:` debug-local marker.
fn parse_marker_offset(rest: &str) -> Option<(String, u64)> {
    let (class, off) = rest.rsplit_once("+0x")?;
    let off = u64::from_str_radix(off, 16).ok()?;
    (!class.is_empty()).then(|| (class.to_string(), off))
}

/// Parse `-[Class selector]` / `+[Class selector]` from a Mach-O method symbol.
fn parse_objc_display(name: &str) -> Option<(bool, String, String)> {
    let (is_class_method, inner) = if let Some(r) = name.strip_prefix('+') {
        (true, r)
    } else {
        (false, name.strip_prefix('-')?)
    };
    let inner = inner.strip_prefix('[')?.strip_suffix(']')?;
    let (class, selector) = inner.split_once(' ')?;
    if class.is_empty() || selector.is_empty() {
        return None;
    }
    Some((is_class_method, class.to_string(), selector.to_string()))
}

fn push_unless_explicit(sites: &mut Vec<DispatchSite>, site: DispatchSite) {
    if !sites.iter().any(|s| {
        s.ea == site.ea
            && s.class_name == site.class_name
            && s.kind == site.kind
            && s.is_class_method == site.is_class_method
    }) {
        DispatchSite::push_unique(sites, site);
    }
}

/// Reasonable method name for a mangled function symbol; placeholder
/// `sub_*` names yield an empty string rather than a guessed method name.
pub fn method_display_name(name: &str) -> String {
    if name.is_empty() || name.starts_with("sub_") {
        return String::new();
    }
    let dem = if crate::symbols::demangle::looks_mangled(name) {
        let d = crate::symbols::demangle::demangle(name);
        if d != name { d } else { name.to_string() }
    } else {
        name.to_string()
    };
    let base = dem
        .split('(')
        .next()
        .unwrap_or(&dem)
        .trim()
        .strip_suffix(" const")
        .unwrap_or_else(|| dem.trim())
        .to_string();
    base
}

/// Fast lookup for frontend call-site annotations over a collected site list.
pub struct DispatchIndex<'a> {
    sites: &'a [DispatchSite],
    by_ea: HashMap<u64, Vec<usize>>,
    by_slot: HashMap<u64, Vec<usize>>,
}

impl<'a> DispatchIndex<'a> {
    pub fn new(sites: &'a [DispatchSite]) -> Self {
        let mut by_ea: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut by_slot: HashMap<u64, Vec<usize>> = HashMap::new();
        for (i, site) in sites.iter().enumerate() {
            by_ea.entry(site.ea).or_default().push(i);
            by_slot.entry(site.slot_offset).or_default().push(i);
        }
        Self {
            sites,
            by_ea,
            by_slot,
        }
    }

    /// Exact annotation for the call at `addr` in `func`, when it resolves
    /// to a known method EA or a unique dispatch slot. `objc` selects which
    /// runtime's sites the frontend considers. Never rewrites code.
    pub fn annotation(&self, func: &Function, addr: Option<u64>, objc: bool) -> Option<String> {
        let addr = addr?;
        let ins = func.instructions.iter().find(|i| i.addr == addr)?;
        if ins.kind != InstrKind::Call {
            return None;
        }
        if let Some(target) = ins.target {
            if let Some(site) = self.by_ea.get(&target).and_then(|idxs| {
                idxs.iter()
                    .map(|&i| &self.sites[i])
                    .filter(|s| s.kind.is_objc() == objc)
                    .min_by_key(|s| s.slot_offset)
            }) {
                return Some(render_annotation(site));
            }
            return None;
        }
        // Indirect call: match the exact displacement in the call operand
        // against a slot, narrowing by this function's class context when
        // available. An ambiguous offset or class produces no annotation.
        let slot = slot_displacement(ins)?;
        let class_context = function_classes(func);
        let candidates: Vec<&DispatchSite> = self
            .by_slot
            .get(&slot)
            .map(|idxs| {
                idxs.iter()
                    .map(|&i| &self.sites[i])
                    .filter(|s| s.kind.is_objc() == objc)
                    .filter(|s| {
                        class_context.is_empty() || class_context.iter().any(|c| c == &s.class_name)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut classes: Vec<&str> = candidates.iter().map(|s| s.class_name.as_str()).collect();
        classes.sort_unstable();
        classes.dedup();
        if classes.len() == 1 {
            candidates
                .iter()
                .min_by_key(|s| s.slot_offset)
                .map(|s| render_annotation(s))
        } else {
            None
        }
    }
}

fn render_annotation(site: &DispatchSite) -> String {
    match site.kind {
        DispatchKind::ItaniumVtable => {
            format!("vtable:{}+0x{:x}", site.class_name, site.slot_offset)
        }
        DispatchKind::MsvcVftable => {
            format!("vftable:{}+0x{:X}", site.class_name, site.slot_offset)
        }
        DispatchKind::ObjcClassMethodList | DispatchKind::ObjcInstanceMethodList => {
            format!(
                "[{}{} {}]",
                if site.is_class_method { '+' } else { '-' },
                site.class_name,
                site.method_name
            )
        }
    }
}

/// Class names corroborated by this function's own name, prototype or
/// RTTI markers. Used only to narrow slot matches; never guessed.
fn function_classes(func: &Function) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |name: &str| {
        if !name.is_empty() && !out.iter().any(|x| x == name) {
            out.push(name.to_string());
        }
    };
    for local in &func.debug_locals {
        for prefix in ["vtable:", "vftable:", "rtti-class:", "delphi-method:"] {
            if let Some(rest) = local.strip_prefix(prefix) {
                let class = rest.split("+0x").next().unwrap_or(rest);
                let class = class.split(':').next().unwrap_or(class);
                add(class);
            }
        }
    }
    for name in [&func.name, &func.prototype] {
        if let Some(inner) = name
            .strip_prefix("-[")
            .or_else(|| name.strip_prefix("+["))
            .and_then(|s| s.split_once(' ').map(|(c, _)| c))
        {
            add(inner);
        }
        if let Some((class, rest)) = name.split_once("::") {
            if !rest.is_empty() {
                add(class);
            }
        }
    }
    out
}

/// Exact `+disp` inside a call instruction's memory operand, if any.
fn slot_displacement(ins: &Instruction) -> Option<u64> {
    let text = ins.operands.trim();
    let open = text.rfind('[')?;
    let close = text[open..].find(']')? + open;
    let inner = &text[open + 1..close];
    let plus = inner.rfind('+')?;
    parse_num(inner[plus + 1..].trim())
}

fn parse_num(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    s.parse::<u64>().ok()
}

/// Append a `/* ... */` call-site note without disturbing code or a
/// trailing `//` comment.
pub fn append_annotation(text: &str, note: &str) -> String {
    if note.is_empty() {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut block: Option<usize> = None;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return format!("{} /* {note} */{}", &text[..i], &text[i..]);
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') && block.is_none() {
            block = Some(i);
        }
        i += 1;
    }
    if let Some(start) = block {
        if let Some(end) = text[start + 2..].find("*/") {
            let close = start + 2 + end;
            return format!("{} {note} {}", &text[..close], &text[close..]);
        }
    }
    format!("{text} /* {note} */")
}
