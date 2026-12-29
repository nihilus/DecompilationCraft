//! Free Pascal (FPC) / Lazarus VMT recovery and `.lfm` form handling.
//!
//! FPC's `TVmt` differs from Delphi's: the class reference points at the
//! VMT base itself, which begins with the header (no `vmtSelfPtr`), and
//! the virtual-method slots follow 13 fixed `TObject` methods.
//!
//! Verified layout, from FPC `rtl/inc/objpash.inc` (`vmt*` constants at
//! lines 92-115, `TVmt` record at line 158;
//! <https://gitlab.com/freepascal.org/fpc/source/-/raw/main/rtl/inc/objpash.inc>)
//! and the generated RTL docs
//! (<https://www.freepascal.org/daily/doc/rtl/system/tvmt.html>,
//! `vmtinstancesize.html`), in pointer-sized slots from the VMT base:
//!
//! ```text
//! slot  field             type            notes
//! ----  ----------------  --------------  ----------------------------------
//!   0   vInstanceSize     SizeInt         class instance size
//!   1   vInstanceSize2    SizeInt         duplicate, should equal -size
//!   2   vParentRef        PPVmt           -> variable holding parent VMT
//!   3   vClassName        PShortString    -> class-name ShortString
//!   4   vDynamicTable     Pointer
//!   5   vMethodTable      PVmtMethodTable published methods
//!   6   vFieldTable       Pointer
//!   7   vTypeInfo         Pointer
//!   8   vInitTable        Pointer
//!   9   vAutoTable        Pointer
//!  10   vIntfTable        PInterfaceTable
//!  11   vMsgStrPtr        PStringMessageTable
//!  12   vDestroy          CodePointer     fixed TObject virtuals, slots 12..24
//!  ...
//!  24   vToString         CodePointer
//!  25   <- first user-defined virtual method slot
//! ```
//!
//! `TVmt.GetvParent` (`rtl/inc/objpas.inc:343-348`) returns `vParentRef^`,
//! so the parent VMT is reached by one dereference. Published methods use
//! FPC `rtl/objpas/typinfo.pp:453-469` (`TVmtMethodTable`,
//! `TVmtMethodEntry`), also documented in `ATRAPSLLC/undelphi`
//! `src/methods.rs:21-31` and `src/vmt.rs:37-66`:
//!
//! ```text
//! vmtMethodTable: u32 Count; Count * { PShortString Name; CodePointer Code }
//! ```
//!
//! Detection is conservative: `vInstanceSize` must be a pointer multiple in
//! `[ptr_size, 16 MiB]`, `vInstanceSize2` must be its wrapped negation (or
//! zero, as observed by undelphi), `vClassName` must point at a plausible
//! Pascal ShortString, `vParentRef` must be 0 or a readable address, and at
//! least [`MIN_VIRTUAL_SLOTS`] consecutive code pointers must start at
//! `vmtMethodStart`. No undocumented offsets are used.
//!
//! Lazarus `.lfm` text forms share the Delphi `.dfm` object syntax
//! (`object Form1: TForm1`, `Caption = '...'`, nested `object`/`end`,
//! `{$R *.lfm}` in the unit); [`lfm_message`] reuses
//! [`crate::rtti_delphi::parse_dfm`]. Binary `.lfm`, FPC extended method
//! tables (`TVmtMethodExTable`), field tables and method bodies are not
//! decoded.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::model::Database;

/// FPC `vmtInstanceSize` upper bound (undelphi `src/vmt.rs`).
const MAX_INSTANCE_SIZE: u64 = 0x100_0000;
/// Longest accepted class/method ShortString.
const MAX_NAME_BYTES: usize = 100;
/// Header slots from the VMT base up to `vmtMethodStart` (`12 * ptr`).
const FPC_HEADER_SLOTS: usize = 12;
/// Fixed `TObject` virtuals: `vDestroy` .. `vToString` = 13 slots.
const FIXED_VIRTUAL_SLOTS: usize = 13;
/// Minimum consecutive code pointers at `vmtMethodStart` for a VMT candidate.
const MIN_VIRTUAL_SLOTS: usize = 5;
/// Hard cap on consecutive code pointers scanned from `vmtMethodStart`.
const MAX_VIRTUAL_SLOTS: usize = 512;
/// Cap on published methods decoded from one `vmtMethodTable`.
const MAX_PUBLISHED_METHODS: usize = 512;
/// Per-virtual-method fields emitted into a `LocalType`.
const MAX_METHOD_FIELDS: usize = 32;
/// Total fields per `LocalType` (mirrors the Delphi/Itanium cap).
const MAX_LOCAL_TYPE_FIELDS: usize = 64;

struct FpcClass {
    vmt_va: u64,
    name: String,
    instance_size: u64,
    parent_word: u64,
    /// Code pointers from `vmtMethodStart` (fixed TObject virtuals first).
    virtuals: Vec<u64>,
    /// Published `(method name, code VA)` from `vmtMethodTable`.
    published: Vec<(String, u64)>,
    method_table: u64,
}

/// FPC compiler / RTL / Lazarus evidence in text or symbol names.
fn fpc_marker_in(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("free pascal") || lower.contains("lazarus") {
        return true;
    }
    // Word-bounded "fpc" avoids matching unrelated substrings; `fpc_` is
    // the standard prefix of FPC RTL symbols (fpc_getmem, fpc_ansistr_...).
    lower.contains("fpc_")
        || lower.match_indices("fpc").any(|(at, _)| {
            let before = lower.as_bytes().get(at.wrapping_sub(1)).copied();
            let after = lower.as_bytes().get(at + 3).copied();
            !before.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !after.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// Gate for the FPC VMT pass and for preferring FPC over Delphi RTTI.
pub fn has_fpc_marker(db: &Database) -> bool {
    if db.compiler.as_deref().is_some_and(fpc_marker_in) {
        return true;
    }
    if db.imports.iter().any(|i| fpc_marker_in(&i.name)) {
        return true;
    }
    db.strings.iter().any(|s| fpc_marker_in(&s.text))
}

fn size_negated(size: u64, ptr_size: usize) -> u64 {
    if ptr_size == 4 {
        u64::from((size as u32).wrapping_neg())
    } else {
        size.wrapping_neg()
    }
}

fn virtual_run_from(
    db: &Database,
    start: u64,
    ptr_size: usize,
    func_addrs: &HashSet<u64>,
) -> Vec<u64> {
    let mut out = Vec::new();
    let mut va = start;
    while out.len() < MAX_VIRTUAL_SLOTS {
        let Some(val) = crate::rtti_delphi::read_word_at(db, va, ptr_size) else {
            break;
        };
        if !crate::rtti_delphi::is_code_ptr(db, val, func_addrs) {
            break;
        }
        out.push(val);
        let Some(next) = va.checked_add(ptr_size as u64) else {
            break;
        };
        va = next;
    }
    out
}

/// `TVmtMethodTable`: `u32 Count; Count * { PShortString Name; ptr Code }`.
/// A malformed or over-large table yields no methods instead of a partial walk.
fn parse_method_table(
    db: &Database,
    va: u64,
    ptr_size: usize,
    func_addrs: &HashSet<u64>,
) -> Vec<(String, u64)> {
    let Some(count) = crate::rtti_delphi::read_u32_at(db, va) else {
        return Vec::new();
    };
    let count = count as usize;
    if count > MAX_PUBLISHED_METHODS {
        return Vec::new();
    }
    let stride = 2 * ptr_size as u64;
    let total = count
        .checked_mul(stride as usize)
        .and_then(|n| n.checked_add(4))
        .unwrap_or(usize::MAX);
    if crate::rtti_delphi::slice_at(db, va, total).is_none() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count);
    let mut cur = va + 4;
    for _ in 0..count {
        let Some(name_ptr) = crate::rtti_delphi::read_word_at(db, cur, ptr_size) else {
            return Vec::new();
        };
        let Some(code_va) = crate::rtti_delphi::read_word_at(db, cur + ptr_size as u64, ptr_size)
        else {
            return Vec::new();
        };
        let Some((name, _)) = crate::rtti_delphi::identifier_at(db, name_ptr) else {
            return Vec::new();
        };
        if code_va != 0 && !crate::rtti_delphi::is_code_ptr(db, code_va, func_addrs) {
            return Vec::new();
        }
        out.push((name, code_va));
        let Some(next) = cur.checked_add(stride) else {
            return Vec::new();
        };
        cur = next;
    }
    out
}

/// Scan pointer-aligned VMT bases in non-executable segments.
fn find_classes(db: &Database, ptr_size: usize) -> Vec<FpcClass> {
    let func_addrs: HashSet<u64> = db.functions.iter().map(|f| f.addr).collect();
    let header_bytes = FPC_HEADER_SLOTS * ptr_size;
    let mut out: Vec<FpcClass> = Vec::new();
    for seg in &db.segments {
        if seg.executable || seg.data.len() < header_bytes {
            continue;
        }
        let step = ptr_size as u64;
        let mut off = ((step - seg.addr % step) % step) as usize;
        while off + header_bytes <= seg.data.len() {
            let vmt_va = seg.addr + off as u64;
            let slot = |idx: usize| -> Option<u64> {
                crate::rtti_delphi::read_word_at(db, vmt_va + idx as u64 * step, ptr_size)
            };
            let size = slot(0).unwrap_or(0);
            if size < ptr_size as u64 || size > MAX_INSTANCE_SIZE || size % step != 0 {
                off += ptr_size;
                continue;
            }
            let size2 = slot(1).unwrap_or(1);
            if size2 != 0 && size2 != size_negated(size, ptr_size) {
                off += ptr_size;
                continue;
            }
            let parent_word = slot(2).unwrap_or(1);
            if parent_word != 0 && !crate::rtti_delphi::in_segments(db, parent_word) {
                off += ptr_size;
                continue;
            }
            let name_ptr = slot(3).unwrap_or(0);
            let Some(name) = crate::rtti_delphi::parse_short_string_at(db, name_ptr) else {
                off += ptr_size;
                continue;
            };
            let Some(methods_start) = vmt_va.checked_add(header_bytes as u64) else {
                off += ptr_size;
                continue;
            };
            let virtuals = virtual_run_from(db, methods_start, ptr_size, &func_addrs);
            if virtuals.len() < MIN_VIRTUAL_SLOTS {
                off += ptr_size;
                continue;
            }
            let method_table = slot(5).unwrap_or(0);
            let published = if crate::rtti_delphi::in_segments(db, method_table) {
                parse_method_table(db, method_table, ptr_size, &func_addrs)
            } else {
                Vec::new()
            };
            out.push(FpcClass {
                vmt_va,
                name,
                instance_size: size,
                parent_word,
                virtuals,
                published,
                method_table,
            });
            off += ptr_size;
        }
    }
    out
}

fn resolve_parent_name(
    db: &Database,
    cand: &FpcClass,
    by_vmt: &HashMap<u64, usize>,
    cands: &[FpcClass],
    ptr_size: usize,
) -> Option<String> {
    // vParentRef is a PPVmt: one dereference gives the parent VMT base.
    let parent_vmt = if by_vmt.contains_key(&cand.parent_word) {
        cand.parent_word
    } else {
        crate::rtti_delphi::read_word_at(db, cand.parent_word, ptr_size)?
    };
    by_vmt.get(&parent_vmt).map(|&i| cands[i].name.clone())
}

/// Recover FPC VMT classes into `db.local_types`, tag and name methods,
/// and return `[RTTI-FPC]` log lines. No FPC marker: no-op.
pub fn apply(db: &mut Database) -> Vec<String> {
    let mut msgs = Vec::new();
    if !has_fpc_marker(db) {
        return msgs;
    }
    let ptr_size = if db.isa.contains("64") { 8usize } else { 4 };
    let mut cands = find_classes(db, ptr_size);
    if cands.is_empty() {
        return msgs;
    }
    cands.sort_by_key(|c| c.vmt_va);
    cands.dedup_by_key(|c| c.vmt_va);
    let by_vmt: HashMap<u64, usize> = cands
        .iter()
        .enumerate()
        .map(|(i, c)| (c.vmt_va, i))
        .collect();

    for cand in &cands {
        let parent_display = match resolve_parent_name(db, cand, &by_vmt, &cands, ptr_size) {
            Some(n) => n,
            None if cand.parent_word == 0 => "-".to_string(),
            None => format!("@0x{:X}", cand.parent_word),
        };
        let user_virtuals = cand.virtuals.len().saturating_sub(FIXED_VIRTUAL_SLOTS);
        msgs.push(format!(
            "[RTTI-FPC] recovered class {} (VMT @0x{:X}, parent {}, {} virtuals, {} published methods)",
            cand.name,
            cand.vmt_va,
            parent_display,
            user_virtuals,
            cand.published.len()
        ));
        if cand.method_table != 0 {
            msgs.push(format!(
                "[RTTI-FPC] class {} method table @0x{:X} ({} methods)",
                cand.name,
                cand.method_table,
                cand.published.len()
            ));
        }

        if !db.local_types.iter().any(|t| t.name == cand.name) {
            let mut fields: Vec<(String, String, usize)> =
                vec![("Pointer".to_string(), "_vmt".to_string(), 0)];
            if user_virtuals <= MAX_METHOD_FIELDS {
                for (i, m) in cand.virtuals[FIXED_VIRTUAL_SLOTS..].iter().enumerate() {
                    fields.push((
                        "Pointer".to_string(),
                        format!("method_{m:X}"),
                        ptr_size + i * ptr_size,
                    ));
                }
            }
            let size = cand.instance_size.max(ptr_size as u64);
            db.local_types.push(crate::model::LocalType {
                name: cand.name.clone(),
                size: size as usize,
                fields,
            });
        }
        if let Some(ty) = db.local_types.iter_mut().find(|t| t.name == cand.name) {
            let virt_fields = if user_virtuals <= MAX_METHOD_FIELDS {
                user_virtuals
            } else {
                0
            };
            for (i, (mname, _)) in cand.published.iter().enumerate() {
                if ty.fields.len() >= MAX_LOCAL_TYPE_FIELDS {
                    break;
                }
                let off = ptr_size + (virt_fields + i) * ptr_size;
                let field = ("Pointer".to_string(), format!("method_{mname}"), off);
                if !ty.fields.iter().any(|f| f.1 == field.1 && f.2 == field.2) {
                    ty.fields.push(field);
                }
            }
        }

        let marker = format!("fpc-method:{}", cand.name);
        for m in &cand.virtuals {
            if let Some(idx) = db.function_index_exact(*m) {
                let f = &mut db.functions[idx];
                if !f.debug_locals.iter().any(|s| s == &marker) {
                    f.debug_locals.push(marker.clone());
                }
            }
        }
        for (mname, code_va) in &cand.published {
            let Some(idx) = db.function_index_exact(*code_va) else {
                continue;
            };
            let full_name = format!("{}.{}", cand.name, mname);
            let method_marker = format!("fpc-method:{full_name}");
            let f = &mut db.functions[idx];
            if crate::rtti_delphi::is_placeholder_name(&f.name, f.addr) {
                f.name = full_name;
            }
            if !f.debug_locals.iter().any(|s| s == &marker) {
                f.debug_locals.push(marker.clone());
            }
            if !f.debug_locals.iter().any(|s| s == &method_marker) {
                f.debug_locals.push(method_marker);
            }
        }
        let vmt_symbol = format!("vmt__{}", crate::rtti_delphi::sanitise_symbol(&cand.name));
        if db.name_for_addr(cand.vmt_va).is_none()
            && !db.data_symbols.iter().any(|(a, _)| *a == cand.vmt_va)
        {
            db.data_symbols.push((cand.vmt_va, vmt_symbol));
        }
    }
    msgs
}

/// Concise `[Lazarus]` load message for a text `.lfm` form blob.
/// Reuses the bounded DFM/LFM object-tree parser; binary forms and
/// non-form data yield `None`.
pub fn lfm_message(res_name: &str, blob: &[u8]) -> Option<String> {
    let head = blob.get(..blob.len().min(16))?;
    let trimmed = head
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .map_or(&head[..], |i| &head[i..]);
    let prefix = String::from_utf8_lossy(trimmed);
    let word = prefix.split_whitespace().next()?;
    if !word.eq_ignore_ascii_case("object")
        && !word.eq_ignore_ascii_case("inherited")
        && !word.eq_ignore_ascii_case("inline")
    {
        return None;
    }
    let objs = crate::rtti_delphi::parse_dfm(blob);
    let root = objs.first()?;
    let sample: Vec<String> = root
        .properties
        .iter()
        .take(3)
        .map(|(k, v)| {
            let clean: String = v
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(40)
                .collect();
            format!("{k}={clean}")
        })
        .collect();
    let mut msg = format!(
        "[Lazarus] {res_name}: {} {} of {} ({} components, {} properties",
        root.kind,
        root.name,
        root.class,
        objs.len(),
        root.properties.len()
    );
    if !sample.is_empty() {
        msg.push_str(&format!("; sample: {}", sample.join(", ")));
    }
    msg.push(')');
    Some(msg)
}

/// Apply a standalone `.lfm` file passed via `--header`: record the
/// `[Lazarus]` load message and add form/component classes to
/// `db.local_types` when not already present.
pub fn apply_lfm_header(db: &mut Database, path: &Path) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("lfm: {}: {e}", path.display()))?;
    let name = path.display().to_string();
    let msg = lfm_message(&name, &bytes)
        .ok_or_else(|| format!("lfm: {name}: no text LFM object tree found"))?;
    for obj in crate::rtti_delphi::parse_dfm(&bytes) {
        if !db
            .local_types
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(&obj.class))
        {
            db.local_types.push(crate::model::LocalType {
                name: obj.class,
                size: 0,
                fields: Vec::new(),
            });
        }
    }
    if !db.load_messages.contains(&msg) {
        db.load_messages.push(msg.clone());
    }
    Ok(vec![msg])
}
