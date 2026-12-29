//! Delphi RTTI (VMT) recovery: class names, instance sizes, parents,
//! virtual methods and published field/method tables from
//! `TVirtualMethodTable` records.
//!
//! A Delphi class reference (`TClass`) points at the user-defined virtual
//! method slots. Behind it (at negative offsets) sits the header: a run of
//! metadata slots followed by the fixed `TObject` virtuals (`Equals`,
//! `GetHashCode`, `ToString` on Delphi 2009+, then `SafeCallException`,
//! `AfterConstruction`, `BeforeDestruction`, `Dispatch`, `DefaultHandler`,
//! `NewInstance`, `FreeInstance`, `Destroy`). Offsets below are in slots
//! (`anchor - N * pointer_size`), because the byte offsets scale with the
//! pointer size:
//!
//! ```text
//! slot (from anchor)  byte backs (32/64)  field
//! ------------------  ------------------  ---------------------------------
//! -19 / -22 / -25     -76 / -88 / -200    SelfPtr       holds the anchor VA
//! -18 / -21 / -24     -72 / -84 / -192    IntfTable
//! -17 / -20 / -23     -68 / -80 / -184    AutoTable
//! -16 / -19 / -22     -64 / -76 / -176    InitTable     managed-field init
//! -15 / -18 / -21     -60 / -72 / -168    TypeInfo      PTypeInfo
//! -14 / -17 / -20     -56 / -68 / -160    FieldTable    published fields
//! -13 / -16 / -19     -52 / -64 / -152    MethodTable   published methods
//! -12 / -15 / -18     -48 / -60 / -144    DynamicTable  dynamic methods
//! -11 / -14 / -17     -44 / -56 / -136    ClassName     PShortString
//! -10 / -13 / -16     -40 / -52 / -128    InstanceSize  u32 cardinal
//!  -9 / -12 / -15     -36 / -48 / -120    Parent        parent VMT reference
//!  -8 / -11 / -14     ... down to Destroy at -1; user virtuals at the anchor
//! ```
//!
//! The three columns are the layouts in the wild:
//! - Delphi 7 through 2007 (Win32): byte backs {76, 44, 40, 36} for
//!   SelfPtr/ClassName/InstanceSize/Parent.
//! - Delphi 2009 and later: Win32 {88, 56, 52, 48} (Equals/GetHashCode/
//!   ToString inserted the extra three slots), Win64 {176, 112, 104, 96}.
//! - Newer Win64: SelfPtr -0xC8, ClassName -0x88, InstanceSize -0x80,
//!   Parent -0x78 (three further header slots).
//!
//! Sources, checked against the implementations they describe:
//! - Embarcadero docwiki, "Internal Data Formats (Delphi)"
//!   (<https://docwiki.embarcadero.com/RADStudio/Alexandria/en/Internal_Data_Formats_(Delphi)>):
//!   the VMT offset table for Win32/Win64/ARM32/ARM64, giving ClassName
//!   -56 (Win32) / -136 (Win64), FieldTable -68 / -160, MethodTable -64 /
//!   -152, TypeInfo -72 / -168, InitTable -76 / -176, DynamicTable -60 /
//!   -144, InstanceSize -52 / -128, Parent -48 / -120.
//! - Delphi Language Guide, "Virtual method table layout" (Win32 offsets
//!   -76 SelfPtr … -36 Parent, -4 Destroy, user virtuals at the anchor).
//! - `deltics/delphi.libs` `rtl/Deltics.VMT.pas:125-128,201-224`: the same
//!   slot order plus `TPublishedMethod = (Size: Word; Address: Pointer;
//!   Name: ShortString)`, with dual comments `-44 / -56` (ClassName),
//!   `-56 / -68` (FieldTable), `-52 / -64` (MethodTable), `-36 / -48`
//!   (Parent) for legacy / 2009+.
//! - `NeverSight/NeverD` `lib/loader/COFF/eh/COFFDelphiEH.cpp`
//!   (`VmtLayouts` {76,44,40,36} / {88,56,52,48}, `VmtLayoutX64`
//!   {176,112,104,96}; the `vmtSelfPtr` self-reference test; InstanceSize
//!   read as u32).
//! - `alex09x/xref` `src/pascal/delphi.rs` (Win64 backs 0xC8/0x88/0x80/0x78;
//!   `vmtParent` points at the variable holding the parent VMT, so it is
//!   dereferenced once).
//! - `undelphi` (`src/vmt.rs`, `src/fields.rs`, `src/methods.rs`,
//!   <https://docs.rs/undelphi/latest/undelphi/vmt/>): the 11 metadata
//!   slots and the on-disk published field/method table layouts (citing
//!   Delphi 6 `Classes.pas` and RAD Studio 10 Seattle `System.TypInfo`).
//!
//! Published tables (all reads bounds-checked and entry-capped):
//! ```text
//! vmtFieldTable:    u16 Count; ptr ClassTab;
//!                   Count * { u32 Offset; u16 TypeIndex; ShortString Name }
//! vmtMethodTable:   u16 Count;
//!                   Count * { u16 Size; ptr CodeAddr; ShortString Name;
//!                             trailing bytes up to Size }
//! vmtDynamicTable:  u16 Count; Count * { u16 Index; ptr CodeAddr }
//! vmtTypeInfo:      PTypeInfo = { u8 Kind; ShortString Name }
//! ```
//!
//! Deliberate simplifications and limitations:
//! - Little-endian only; pointer size is 8 when `db.isa` contains `"64"`,
//!   else 4 (Delphi targets are Win32/Win64).
//! - Field types (`TypeIndex` into `ClassTab`) and method parameter
//!   signatures are not resolved: emitted fields use `"Pointer"` as their
//!   type, and published-method `LocalType` fields use synthetic offsets
//!   after the virtual-method slots.
//! - There is no Delphi `vmtStringTable` or `vmtGlobalClassName` slot in the
//!   documented layouts above (the message-string table `vmtMsgStrPtr` is
//!   Free Pascal, handled by [`super::fpc`]). Class-name strings are
//!   read from `vmtClassName`; DFM/LFM form resources are parsed separately
//!   by [`dfm_message`] and [`super::fpc::lfm_message`] from the PE
//!   resource bytes.
//! - The strong pass needs at least 2 consecutive user virtual methods,
//!   the fallback 3, so `TObject` itself (and classes adding fewer than
//!   that) are not recovered, and such a class makes a poor parent name
//!   (shown as its unresolved `@VA`).
//! - The Free Pascal (FPC) VMT layout differs (no SelfPtr slot, different
//!   field order) and is recovered by [`super::fpc::apply`].
//! - `InstanceSize` is read as the low u32 of its slot. (Older headers
//!   type the slot `PLongint`; the Language Guide, NeverD and xref all
//!   treat the stored value itself as the cardinal size.)
//! - Parent is resolved both ways: directly when the slot holds the
//!   parent anchor, and indirectly (one dereference) when it holds the
//!   address of the variable holding it, as real Delphi binaries do.
//!
//! Two passes find candidates:
//! 1. Strong pass: at every pointer-aligned VA, the `vmtSelfPtr` slot of
//!    one of the layouts above must contain that VA itself (the decisive
//!    test NeverD/xref use), the ClassName slot must point at a plausible
//!    Pascal ShortString, InstanceSize must be nonzero, below 1 MiB and a
//!    multiple of the pointer size, Parent must be 0 or readable, and at
//!    least 2 consecutive code pointers follow the anchor.
//! 2. Fallback pass (no SelfPtr needed): ShortString class names are
//!    collected first, then each run of >= 3 code pointers is tried as a
//!    method table whose header sits at one of the known slot backs
//!    (allowing the run to start inside the fixed TObject virtuals), or in
//!    a compact header immediately before the anchor
//!    (`ClassName, InstanceSize, Parent` in real order, or
//!    `InstanceSize, Parent, ClassName`). One candidate per run.
//!
//! Propagation: one `LocalType` per class name (`size` = InstanceSize;
//! `_vmt` at 0, published fields at their decoded offsets, virtual-method
//! `method_<addr>` fields at synthetic slots when the method count is at
//! most 32, published `method_<name>` fields at synthetic slots after
//! them, capped at 64 fields total), a `delphi-method:<Class>` marker in
//! `debug_locals` of functions at virtual method addresses, published
//! method names (`Class.Method`) applied to placeholder `sub_*` function
//! names with a `delphi-method:<Class>.<Method>` marker, a `vmt__<Class>`
//! `data_symbols` entry at the anchor when unnamed, and `[RTTI-Delphi]` /
//! `[DFM]` log lines.

use std::collections::{HashMap, HashSet};

/// Longest accepted name ShortString (task heuristic; the encoding
/// allows 255, identifiers in practice are far shorter).
const MAX_NAME_BYTES: usize = 100;
/// InstanceSize must be nonzero and below this (1 MiB), ptr-multiple.
const MAX_INSTANCE_SIZE: u64 = 0x10_0000;
/// A fallback method run / recovered VMT needs at least this many code pointers.
const MIN_METHODS: usize = 3;
/// A SelfPtr-confirmed strong VMT needs at least this many code pointers.
const MIN_STRONG_METHODS: usize = 2;
/// Hard cap on one method run, so a long run of code-like data ends.
const MAX_METHODS: usize = 4096;
/// Per-virtual-method fields are only emitted up to this many methods.
const MAX_METHOD_FIELDS: usize = 32;
/// Total fields per `LocalType` (mirrors the Itanium/MSVC cap).
const MAX_LOCAL_TYPE_FIELDS: usize = 64;
/// Max entries decoded from one VMT metadata table.
const MAX_TABLE_ENTRIES: usize = 512;
/// Max byte size of one published-method table entry.
const MAX_METHOD_ENTRY_BYTES: usize = 4096;
/// Fallback pass: how many fixed TObject slots a run may start inside.
const MAX_FIXED_SLOTS: usize = 16;

/// Bounded text-DFM parsing limits.
const MAX_DFM_BYTES: usize = 64 * 1024;
const MAX_DFM_LINES: usize = 4096;
const MAX_DFM_OBJECTS: usize = 256;
const MAX_DFM_PROPS: usize = 64;
const MAX_DFM_DEPTH: usize = 32;

/// One header layout, distances from the anchor in pointer-sized slots.
#[derive(Clone, Copy)]
struct Layout {
    /// SelfPtr back distance; 0 for the compact fallback layouts.
    self_back: usize,
    name_back: usize,
    size_back: usize,
    parent_back: usize,
}

impl Layout {
    /// VA of metadata slot `idx`, counting from `vmtSelfPtr` (0) through
    /// `vmtParent` (10). Compact layouts have no metadata block.
    fn meta_va(&self, anchor: u64, idx: usize, ptr_size: usize) -> Option<u64> {
        if self.self_back == 0 || idx > 10 {
            return None;
        }
        let back = self.self_back.checked_sub(idx)?;
        anchor.checked_sub(back as u64 * ptr_size as u64)
    }
}

/// Real Delphi layouts (see module docs): legacy, 2009+, newer Win64.
const REAL_LAYOUTS: &[Layout] = &[
    Layout {
        self_back: 19,
        name_back: 11,
        size_back: 10,
        parent_back: 9,
    },
    Layout {
        self_back: 22,
        name_back: 14,
        size_back: 13,
        parent_back: 12,
    },
    Layout {
        self_back: 25,
        name_back: 17,
        size_back: 16,
        parent_back: 15,
    },
];

/// Compact headers immediately before the method slots, for binaries /
/// fixtures without a SelfPtr slot: real field order, then the order in
/// which the fields are often listed (InstanceSize, Parent, ClassName).
const COMPACT_LAYOUTS: &[Layout] = &[
    Layout {
        self_back: 0,
        name_back: 3,
        size_back: 2,
        parent_back: 1,
    },
    Layout {
        self_back: 0,
        name_back: 1,
        size_back: 3,
        parent_back: 2,
    },
];

/// Contents decoded from the optional VMT metadata slots.
#[derive(Clone, Default)]
struct VmtMeta {
    intf_table: u64,
    auto_table: u64,
    init_table: u64,
    type_info: u64,
    field_table: u64,
    method_table: u64,
    dynamic_table: u64,
    fields: Vec<(String, u32)>,
    published_methods: Vec<(String, u64)>,
    dynamic_count: usize,
    type_info_name: Option<String>,
}

impl VmtMeta {
    fn has_tables(&self) -> bool {
        self.field_table != 0
            || self.method_table != 0
            || self.dynamic_table != 0
            || self.type_info != 0
            || self.init_table != 0
    }
}

#[derive(Clone)]
struct Candidate {
    /// Anchor VA: the address a `TClass` / instance `_vmt` field holds,
    /// i.e. the first user-defined virtual slot.
    anchor: u64,
    name: String,
    instance_size: u64,
    parent_word: u64,
    methods: Vec<u64>,
    meta: VmtMeta,
}

fn read_le(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| u64::from(b) << (8 * i))
        .sum()
}

/// Bounds-checked byte slice of `len` at `va`, entirely within one segment.
pub(crate) fn slice_at(db: &crate::model::Database, va: u64, len: usize) -> Option<&[u8]> {
    for seg in &db.segments {
        if va >= seg.addr {
            let off = (va - seg.addr) as usize;
            if let Some(end) = off.checked_add(len) {
                if let Some(bytes) = seg.data.get(off..end) {
                    return Some(bytes);
                }
            }
        }
    }
    None
}

/// Bounds-checked pointer-sized little-endian word at `va`.
pub(crate) fn read_word_at(db: &crate::model::Database, va: u64, ptr_size: usize) -> Option<u64> {
    slice_at(db, va, ptr_size).map(read_le)
}

/// Bounds-checked u16 at `va`.
pub(crate) fn read_u16_at(db: &crate::model::Database, va: u64) -> Option<u16> {
    let b = slice_at(db, va, 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// Bounds-checked u32 at `va` (InstanceSize and field offsets are u32).
pub(crate) fn read_u32_at(db: &crate::model::Database, va: u64) -> Option<u32> {
    let b = slice_at(db, va, 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn in_segments(db: &crate::model::Database, va: u64) -> bool {
    db.segments.iter().any(|s| s.contains(va))
}

pub(crate) fn is_code_ptr(
    db: &crate::model::Database,
    val: u64,
    func_addrs: &HashSet<u64>,
) -> bool {
    func_addrs.contains(&val) || db.segments.iter().any(|s| s.executable && s.contains(val))
}

/// Consecutive code pointers starting at `anchor`, within segment data.
fn method_run_from(
    db: &crate::model::Database,
    anchor: u64,
    ptr_size: usize,
    func_addrs: &HashSet<u64>,
) -> Vec<u64> {
    let mut out = Vec::new();
    let mut va = anchor;
    while out.len() < MAX_METHODS {
        let Some(val) = read_word_at(db, va, ptr_size) else {
            break;
        };
        if !is_code_ptr(db, val, func_addrs) {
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

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_name_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$')
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// A plausible Pascal class name: a letter or `_`, then identifier
/// characters (`.` for nested names such as `TList.TEnumerator`).
pub(crate) fn valid_class_name(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
        return None;
    }
    if !is_name_start(bytes[0]) || !bytes[1..].iter().all(|&b| is_name_cont(b)) {
        return None;
    }
    String::from_utf8(bytes.to_vec()).ok()
}

/// A plausible Pascal field/method identifier (no `.` or `$`).
pub(crate) fn valid_identifier(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
        return None;
    }
    if !is_name_start(bytes[0]) || !bytes[1..].iter().all(|&b| is_ident_cont(b)) {
        return None;
    }
    String::from_utf8(bytes.to_vec()).ok()
}

/// Inline Pascal ShortString at `off` in `buf`: length byte + name bytes.
/// Returns the name and the number of bytes consumed.
fn short_string_in(buf: &[u8], off: usize) -> Option<(String, usize)> {
    let len = *buf.get(off)? as usize;
    if len == 0 || len > MAX_NAME_BYTES {
        return None;
    }
    let bytes = buf.get(off + 1..off + 1 + len)?;
    Some((valid_identifier(bytes)?, 1 + len))
}

/// Pascal ShortString at `va`: length byte, then that many name bytes.
pub(crate) fn parse_short_string_at(db: &crate::model::Database, va: u64) -> Option<String> {
    for seg in &db.segments {
        if va >= seg.addr && seg.contains(va) {
            let off = (va - seg.addr) as usize;
            let len = *seg.data.get(off)? as usize;
            if len == 0 || len > MAX_NAME_BYTES {
                return None;
            }
            let bytes = seg.data.get(off + 1..off + 1 + len)?;
            return valid_class_name(bytes);
        }
    }
    None
}

/// Identifier ShortString at `va`; returns the name and its byte length.
pub(crate) fn identifier_at(db: &crate::model::Database, va: u64) -> Option<(String, usize)> {
    for seg in &db.segments {
        if va >= seg.addr && seg.contains(va) {
            let off = (va - seg.addr) as usize;
            return short_string_in(&seg.data, off);
        }
    }
    None
}

/// Every plausible class-name ShortString in any segment, VA -> name.
/// The byte after the name (when present) must not extend it, which
/// rejects truncated decodings of longer strings.
fn scan_short_strings(db: &crate::model::Database) -> HashMap<u64, String> {
    let mut out: HashMap<u64, String> = HashMap::new();
    for seg in &db.segments {
        let data = &seg.data;
        if data.len() < 2 {
            continue;
        }
        for off in 0..data.len() {
            let len = data[off] as usize;
            if len == 0 || len > MAX_NAME_BYTES || off + 1 + len > data.len() {
                continue;
            }
            if !is_name_start(data[off + 1]) {
                continue;
            }
            let after = off + 1 + len;
            if after < data.len() && is_name_cont(data[after]) {
                continue;
            }
            if let Some(name) = valid_class_name(&data[off + 1..after]) {
                out.insert(seg.addr + off as u64, name);
            }
        }
    }
    out
}

fn instance_size_ok(size: u64, ptr_size: usize) -> bool {
    size != 0 && size < MAX_INSTANCE_SIZE && size % ptr_size as u64 == 0
}

fn parent_word_ok(db: &crate::model::Database, word: u64) -> bool {
    word == 0 || in_segments(db, word)
}

/// Delphi `vmtFieldTable`: `u16 Count; ptr ClassTab; Count * { u32 Offset;
/// u16 TypeIndex; ShortString Name }`. Malformed or over-large tables yield
/// no fields rather than a partial or unbounded walk.
fn parse_field_table(
    db: &crate::model::Database,
    va: u64,
    ptr_size: usize,
    instance_size: u64,
) -> Vec<(String, u32)> {
    parse_field_table_opt(db, va, ptr_size, instance_size).unwrap_or_default()
}

fn parse_field_table_opt(
    db: &crate::model::Database,
    va: u64,
    ptr_size: usize,
    instance_size: u64,
) -> Option<Vec<(String, u32)>> {
    let count = read_u16_at(db, va)? as usize;
    if count > MAX_TABLE_ENTRIES {
        return None;
    }
    let class_tab = read_word_at(db, va.checked_add(2)?, ptr_size)?;
    if class_tab != 0 && !in_segments(db, class_tab) {
        return None;
    }
    let mut cur = va.checked_add(2)?.checked_add(ptr_size as u64)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = read_u32_at(db, cur)?;
        if u64::from(offset) >= instance_size {
            return None;
        }
        read_u16_at(db, cur.checked_add(4)?)?;
        let (name, used) = identifier_at(db, cur.checked_add(6)?)?;
        out.push((name, offset));
        cur = cur.checked_add(6)?.checked_add(used as u64)?;
    }
    Some(out)
}

/// Delphi `vmtMethodTable`: `u16 Count; Count * { u16 Size; ptr CodeAddr;
/// ShortString Name; trailer bytes up to Size }`.
fn parse_method_table(db: &crate::model::Database, va: u64, ptr_size: usize) -> Vec<(String, u64)> {
    parse_method_table_opt(db, va, ptr_size).unwrap_or_default()
}

fn parse_method_table_opt(
    db: &crate::model::Database,
    va: u64,
    ptr_size: usize,
) -> Option<Vec<(String, u64)>> {
    let count = read_u16_at(db, va)? as usize;
    if count > MAX_TABLE_ENTRIES {
        return None;
    }
    let mut cur = va.checked_add(2)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let size = read_u16_at(db, cur)? as usize;
        let code_off = cur.checked_add(2)?;
        let code_va = read_word_at(db, code_off, ptr_size)?;
        if code_va != 0 && !in_segments(db, code_va) {
            return None;
        }
        let (name, used) = identifier_at(db, code_off.checked_add(ptr_size as u64)?)?;
        let bare = 2 + ptr_size + used;
        if size < bare || size > MAX_METHOD_ENTRY_BYTES || slice_at(db, cur, size).is_none() {
            return None;
        }
        out.push((name, code_va));
        cur = cur.checked_add(size as u64)?;
    }
    Some(out)
}

/// Delphi `vmtDynamicTable`: `u16 Count; Count * { u16 Index; ptr CodeAddr }`.
/// Only the count is surfaced; dynamic dispatch indices are not propagated.
fn parse_dynamic_table_count(
    db: &crate::model::Database,
    va: u64,
    ptr_size: usize,
) -> Option<usize> {
    let count = read_u16_at(db, va)? as usize;
    if count > MAX_TABLE_ENTRIES {
        return None;
    }
    let stride = 2 + ptr_size as u64;
    let total = (count as u64).checked_mul(stride)?;
    slice_at(db, va.checked_add(2)?, total as usize)?;
    Some(count)
}

/// `PTypeInfo` header: `Kind: u8; Name: ShortString`.
fn parse_type_info_name(db: &crate::model::Database, va: u64) -> Option<String> {
    slice_at(db, va, 2)?;
    identifier_at(db, va.checked_add(1)?).map(|(n, _)| n)
}

/// Decode all metadata slots of a real VMT header. For a compact fallback
/// header there are no metadata slots, so the result stays empty.
fn read_meta(
    db: &crate::model::Database,
    anchor: u64,
    layout: &Layout,
    ptr_size: usize,
    instance_size: u64,
) -> VmtMeta {
    let mut meta = VmtMeta::default();
    let word = |idx: usize| -> u64 {
        layout
            .meta_va(anchor, idx, ptr_size)
            .and_then(|va| read_word_at(db, va, ptr_size))
            .unwrap_or(0)
    };
    meta.intf_table = word(1);
    meta.auto_table = word(2);
    meta.init_table = word(3);
    meta.type_info = word(4);
    meta.field_table = word(5);
    meta.method_table = word(6);
    meta.dynamic_table = word(7);
    if meta.field_table != 0 && in_segments(db, meta.field_table) {
        meta.fields = parse_field_table(db, meta.field_table, ptr_size, instance_size);
    }
    if meta.method_table != 0 && in_segments(db, meta.method_table) {
        meta.published_methods = parse_method_table(db, meta.method_table, ptr_size);
    }
    if meta.dynamic_table != 0 && in_segments(db, meta.dynamic_table) {
        meta.dynamic_count =
            parse_dynamic_table_count(db, meta.dynamic_table, ptr_size).unwrap_or(0);
    }
    if meta.type_info != 0 && in_segments(db, meta.type_info) {
        meta.type_info_name = parse_type_info_name(db, meta.type_info);
    }
    meta
}

/// Shared header checks for one layout at `anchor`: ClassName must give
/// `name`, InstanceSize must be plausible, Parent 0 or readable.
/// Returns (name, name_ptr, instance_size, parent_word).
fn header_at(
    db: &crate::model::Database,
    anchor: u64,
    layout: &Layout,
    ptr_size: usize,
    names: &HashMap<u64, String>,
) -> Option<(String, u64, u64, u64)> {
    let back = |slots: usize| anchor.checked_sub(slots as u64 * ptr_size as u64);
    let name_ptr = read_word_at(db, back(layout.name_back)?, ptr_size)?;
    let name = names
        .get(&name_ptr)
        .cloned()
        .or_else(|| parse_short_string_at(db, name_ptr))?;
    let size = u64::from(read_u32_at(db, back(layout.size_back)?)?);
    if !instance_size_ok(size, ptr_size) {
        return None;
    }
    let parent_word = read_word_at(db, back(layout.parent_back)?, ptr_size)?;
    if !parent_word_ok(db, parent_word) {
        return None;
    }
    Some((name, name_ptr, size, parent_word))
}

/// Strong pass: aligned VA whose layout's SelfPtr slot holds the VA.
fn primary_candidates(
    db: &crate::model::Database,
    ptr_size: usize,
    func_addrs: &HashSet<u64>,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    let empty_names: HashMap<u64, String> = HashMap::new();
    for seg in &db.segments {
        if seg.data.len() < ptr_size {
            continue;
        }
        let mut off = ((ptr_size as u64 - seg.addr % ptr_size as u64) % ptr_size as u64) as usize;
        while off + ptr_size <= seg.data.len() {
            let anchor = seg.addr + off as u64;
            for layout in REAL_LAYOUTS {
                let Some(self_va) = anchor.checked_sub(layout.self_back as u64 * ptr_size as u64)
                else {
                    continue;
                };
                if read_word_at(db, self_va, ptr_size) != Some(anchor) {
                    continue;
                }
                let Some((name, _name_ptr, size, parent_word)) =
                    header_at(db, anchor, layout, ptr_size, &empty_names)
                else {
                    continue;
                };
                let methods = method_run_from(db, anchor, ptr_size, func_addrs);
                if methods.len() < MIN_STRONG_METHODS {
                    continue;
                }
                let meta = read_meta(db, anchor, layout, ptr_size, size);
                out.push(Candidate {
                    anchor,
                    name,
                    instance_size: size,
                    parent_word,
                    methods,
                    meta,
                });
                break;
            }
            off += ptr_size;
        }
    }
    out
}

/// Maximal runs of >= MIN_METHODS code pointers at aligned slots,
/// per segment: (run_start, run values).
fn find_runs(
    db: &crate::model::Database,
    ptr_size: usize,
    func_addrs: &HashSet<u64>,
) -> Vec<(u64, Vec<u64>)> {
    let mut out = Vec::new();
    for seg in &db.segments {
        if seg.data.len() < ptr_size {
            continue;
        }
        let mut off = ((ptr_size as u64 - seg.addr % ptr_size as u64) % ptr_size as u64) as usize;
        let mut run: Vec<u64> = Vec::new();
        let mut run_start = 0u64;
        while off + ptr_size <= seg.data.len() {
            let val = read_le(&seg.data[off..off + ptr_size]);
            if is_code_ptr(db, val, func_addrs) && run.len() < MAX_METHODS {
                if run.is_empty() {
                    run_start = seg.addr + off as u64;
                }
                run.push(val);
            } else {
                if run.len() >= MIN_METHODS {
                    out.push((run_start, std::mem::take(&mut run)));
                } else {
                    run.clear();
                }
            }
            off += ptr_size;
        }
        if run.len() >= MIN_METHODS {
            out.push((run_start, run));
        }
    }
    out
}

/// Fallback pass: one candidate per code-pointer run. The anchor may sit
/// up to MAX_FIXED_SLOTS into the run (the run can start inside the
/// fixed TObject virtuals when their first slot is nil/non-code).
fn fallback_candidates(
    db: &crate::model::Database,
    ptr_size: usize,
    func_addrs: &HashSet<u64>,
    names: &HashMap<u64, String>,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    for (run_start, run) in find_runs(db, ptr_size, func_addrs) {
        'runs: for delta in 0..=MAX_FIXED_SLOTS {
            if delta >= run.len() {
                break;
            }
            let methods: Vec<u64> = run[delta..].to_vec();
            if methods.len() < MIN_METHODS {
                continue;
            }
            let anchor = run_start + delta as u64 * ptr_size as u64;
            for layout in REAL_LAYOUTS.iter().chain(COMPACT_LAYOUTS.iter()) {
                let Some((name, _name_ptr, size, parent_word)) =
                    header_at(db, anchor, layout, ptr_size, names)
                else {
                    continue;
                };
                let meta = read_meta(db, anchor, layout, ptr_size, size);
                out.push(Candidate {
                    anchor,
                    name,
                    instance_size: size,
                    parent_word,
                    methods,
                    meta,
                });
                break 'runs;
            }
        }
    }
    out
}

/// Parent class name for `cand`: direct anchor, or one dereference of
/// the parent reference variable (the real Delphi encoding).
fn resolve_parent_name(
    db: &crate::model::Database,
    cand: &Candidate,
    by_anchor: &HashMap<u64, usize>,
    cands: &[Candidate],
    ptr_size: usize,
) -> Option<String> {
    if cand.parent_word == 0 {
        return None;
    }
    if let Some(&i) = by_anchor.get(&cand.parent_word) {
        return Some(cands[i].name.clone());
    }
    let target = read_word_at(db, cand.parent_word, ptr_size)?;
    by_anchor.get(&target).map(|&i| cands[i].name.clone())
}

fn looks_like_class_name_string(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() >= 3
        && b[0] == b'T'
        && b[1].is_ascii_uppercase()
        && b[2..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Delphi/Borland markers: compiler, imports or strings naming
/// System.SysUtils / a `.bpl` package / VCL, or a class-name string.
fn has_delphi_marker(db: &crate::model::Database) -> bool {
    let has_marker_word = |s: &str| {
        let l = s.to_lowercase();
        l.contains("delphi")
            || l.contains("borland")
            || l.contains("sysutils")
            || l.contains(".bpl")
            || l.contains("vcl")
    };
    if db.compiler.as_deref().is_some_and(has_marker_word) {
        return true;
    }
    if db.imports.iter().any(|i| has_marker_word(&i.name)) {
        return true;
    }
    db.strings
        .iter()
        .any(|s| has_marker_word(&s.text) || looks_like_class_name_string(&s.text))
}

pub(crate) fn sanitise_symbol(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

pub(crate) fn is_placeholder_name(name: &str, addr: u64) -> bool {
    name.is_empty() || name == crate::model::Database::sub_name(addr)
}

/// One object parsed from a text DFM resource.
#[derive(Clone, Debug, Default)]
pub struct DfmObject {
    /// `object`, `inherited` or `inline`.
    pub kind: String,
    pub name: String,
    pub class: String,
    /// `(property name, raw value)` pairs, capped at `MAX_DFM_PROPS`.
    pub properties: Vec<(String, String)>,
    pub children: usize,
}

fn dfm_object_header(line: &str) -> Option<DfmObject> {
    let line = line.split("//").next()?.trim();
    let (head, class) = line.split_once(':')?;
    let class = class.trim().trim_end_matches(']').trim();
    if class.is_empty()
        || !class.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !class.bytes().all(is_name_cont)
    {
        return None;
    }
    let mut parts = head.split_whitespace();
    let kind = parts.next()?.to_ascii_lowercase();
    if !matches!(kind.as_str(), "object" | "inherited" | "inline") {
        return None;
    }
    let name = parts.next()?.trim_end_matches(']');
    if parts.next().is_some()
        || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !name.bytes().all(is_name_cont)
    {
        return None;
    }
    Some(DfmObject {
        kind,
        name: name.to_string(),
        class: class.to_string(),
        properties: Vec::new(),
        children: 0,
    })
}

fn dfm_property_line(line: &str) -> Option<(String, String)> {
    let (lhs, rhs) = line.split_once('=')?;
    let key = lhs.trim();
    if key.is_empty()
        || !key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !key.bytes().all(is_ident_cont)
    {
        return None;
    }
    let val = rhs.trim();
    if val.is_empty() {
        return None;
    }
    Some((key.to_string(), val.to_string()))
}

/// Parse a text DFM (`object`/`inherited`/`inline Name: Class`, property
/// lines, nested `end`). Bounded in bytes, lines, depth, objects and
/// properties; binary TPF0 forms and non-DFM data yield an empty vector.
pub fn parse_dfm(blob: &[u8]) -> Vec<DfmObject> {
    let data = blob.get(..blob.len().min(MAX_DFM_BYTES)).unwrap_or(blob);
    let text = String::from_utf8_lossy(data);
    let mut objs: Vec<DfmObject> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut lines_seen = 0usize;
    for raw in text.lines() {
        lines_seen += 1;
        if lines_seen > MAX_DFM_LINES || objs.len() >= MAX_DFM_OBJECTS {
            break;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with('{') {
            continue;
        }
        if line.eq_ignore_ascii_case("end") || line.starts_with("end>") || line.starts_with("end]")
        {
            stack.pop();
            continue;
        }
        if let Some(obj) = dfm_object_header(line) {
            if stack.len() >= MAX_DFM_DEPTH {
                break;
            }
            if let Some(&parent) = stack.last() {
                objs[parent].children += 1;
            }
            stack.push(objs.len());
            objs.push(obj);
        } else if let Some(prop) = dfm_property_line(line)
            && let Some(&parent) = stack.last()
            && objs[parent].properties.len() < MAX_DFM_PROPS
        {
            objs[parent].properties.push(prop);
        }
    }
    objs
}

/// Concise `[DFM]` load message for a PE RCDATA / `.dfm` resource blob.
/// Recognises text DFM forms (`object ...: TForm`), delegates Lazarus
/// forms (with `LCLVersion`) to [`super::fpc::lfm_message`], and reports
/// binary `TPF0` forms without decoding them. Returns `None` for other
/// RCDATA.
pub fn dfm_message(res_name: &str, blob: &[u8]) -> Option<String> {
    let head = blob.get(..blob.len().min(16))?;
    let trimmed = head
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .map_or(&head[..], |i| &head[i..]);
    if trimmed.starts_with(b"\xffTPF0") || trimmed.starts_with(b"TPF0") {
        return Some(format!(
            "[DFM] {res_name}: binary TPF0 form ({} bytes, not decoded)",
            blob.len()
        ));
    }
    let prefix = String::from_utf8_lossy(trimmed).to_ascii_lowercase();
    if !prefix.starts_with("object ")
        && !prefix.starts_with("inherited ")
        && !prefix.starts_with("inline ")
    {
        return None;
    }
    let objs = parse_dfm(blob);
    let root = objs.first()?;
    // Lazarus LFM in an unnamed RCDATA resource carries LCLVersion.
    if !res_name.to_ascii_lowercase().ends_with(".dfm")
        && root
            .properties
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("LCLVersion"))
    {
        return super::fpc::lfm_message(res_name, blob);
    }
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
        "[DFM] {res_name}: {} {} of {} ({} properties, {} components",
        root.kind,
        root.name,
        root.class,
        root.properties.len(),
        root.children
    );
    if !sample.is_empty() {
        msg.push_str(&format!("; sample: {}", sample.join(", ")));
    }
    msg.push(')');
    Some(msg)
}

/// Recover Delphi classes into `db.local_types`, tag and name method
/// functions, name VMT anchors, and return `[RTTI-Delphi]` log lines.
/// No Delphi marker: no-op.
pub fn apply(db: &mut crate::model::Database) -> Vec<String> {
    let mut msgs = Vec::new();
    if !has_delphi_marker(db) {
        return msgs;
    }
    // Heuristic pointer size: registry isa ids containing "64"
    // (x86_64, ...) use 8-byte pointers; the rest 4-byte.
    let ptr_size = if db.isa.contains("64") { 8usize } else { 4 };
    let func_addrs: HashSet<u64> = db.functions.iter().map(|f| f.addr).collect();

    // Strong (SelfPtr) candidates first; fallback never replaces them.
    let mut by_anchor: HashMap<u64, Candidate> = HashMap::new();
    for cand in primary_candidates(db, ptr_size, &func_addrs) {
        by_anchor.insert(cand.anchor, cand);
    }
    let names = scan_short_strings(db);
    for cand in fallback_candidates(db, ptr_size, &func_addrs, &names) {
        by_anchor.entry(cand.anchor).or_insert(cand);
    }
    if by_anchor.is_empty() {
        return msgs;
    }

    let mut cands: Vec<Candidate> = by_anchor.into_values().collect();
    cands.sort_by_key(|c| c.anchor);
    let index_by_anchor: HashMap<u64, usize> = cands
        .iter()
        .enumerate()
        .map(|(i, c)| (c.anchor, i))
        .collect();

    for cand in &cands {
        let parent_display = match resolve_parent_name(db, cand, &index_by_anchor, &cands, ptr_size)
        {
            Some(n) => n,
            None if cand.parent_word == 0 => "-".to_string(),
            None => format!("@0x{:X}", cand.parent_word),
        };
        msgs.push(format!(
            "[RTTI-Delphi] recovered class {} (VMT @0x{:X}, parent {}, {} methods)",
            cand.name,
            cand.anchor,
            parent_display,
            cand.methods.len()
        ));
        if cand.methods.len() > MAX_METHOD_FIELDS {
            msgs.push(format!(
                "[RTTI-Delphi] class {} has {} methods; method fields omitted (cap {})",
                cand.name,
                cand.methods.len(),
                MAX_METHOD_FIELDS
            ));
        }
        if cand.meta.has_tables() {
            let mut parts = Vec::new();
            if cand.meta.field_table != 0 {
                parts.push(format!(
                    "field table @0x{:X} ({} fields)",
                    cand.meta.field_table,
                    cand.meta.fields.len()
                ));
            }
            if cand.meta.method_table != 0 {
                parts.push(format!(
                    "method table @0x{:X} ({} methods)",
                    cand.meta.method_table,
                    cand.meta.published_methods.len()
                ));
            }
            if cand.meta.dynamic_table != 0 {
                parts.push(format!(
                    "dynamic table @0x{:X} ({} methods)",
                    cand.meta.dynamic_table, cand.meta.dynamic_count
                ));
            }
            if cand.meta.type_info != 0 {
                parts.push(match &cand.meta.type_info_name {
                    Some(n) => format!("typeinfo {n} @0x{:X}", cand.meta.type_info),
                    None => format!("typeinfo @0x{:X}", cand.meta.type_info),
                });
            }
            if cand.meta.init_table != 0 {
                parts.push(format!("init table @0x{:X}", cand.meta.init_table));
            }
            msgs.push(format!(
                "[RTTI-Delphi] class {}: {}",
                cand.name,
                parts.join(", ")
            ));
        }

        if !db.local_types.iter().any(|t| t.name == cand.name) {
            let mut fields: Vec<(String, String, usize)> =
                vec![("Pointer".to_string(), "_vmt".to_string(), 0)];
            if cand.methods.len() <= MAX_METHOD_FIELDS {
                for (i, m) in cand.methods.iter().enumerate() {
                    fields.push((
                        "Pointer".to_string(),
                        format!("method_{m:X}"),
                        ptr_size + i * ptr_size,
                    ));
                }
            }
            let size = if cand.instance_size >= ptr_size as u64 {
                cand.instance_size
            } else {
                ptr_size as u64
            };
            db.local_types.push(crate::model::LocalType {
                name: cand.name.clone(),
                size: size as usize,
                fields,
            });
        }

        if let Some(ty) = db.local_types.iter_mut().find(|t| t.name == cand.name) {
            for (fname, foff) in &cand.meta.fields {
                if ty.fields.len() >= MAX_LOCAL_TYPE_FIELDS {
                    break;
                }
                let field = ("Pointer".to_string(), fname.clone(), *foff as usize);
                if !ty.fields.iter().any(|f| f.1 == field.1 && f.2 == field.2) {
                    ty.fields.push(field);
                }
            }
            let virt_fields = if cand.methods.len() <= MAX_METHOD_FIELDS {
                cand.methods.len()
            } else {
                0
            };
            for (i, (mname, _)) in cand.meta.published_methods.iter().enumerate() {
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

        let marker = format!("delphi-method:{}", cand.name);
        for m in &cand.methods {
            if let Some(idx) = db.function_index_exact(*m) {
                let f = &mut db.functions[idx];
                if !f.debug_locals.iter().any(|s| s == &marker) {
                    f.debug_locals.push(marker.clone());
                }
            }
        }
        for (mname, code_va) in &cand.meta.published_methods {
            let Some(idx) = db.function_index_exact(*code_va) else {
                continue;
            };
            let full_name = format!("{}.{}", cand.name, mname);
            let method_marker = format!("delphi-method:{full_name}");
            let f = &mut db.functions[idx];
            if is_placeholder_name(&f.name, f.addr) {
                f.name = full_name;
            }
            if !f.debug_locals.iter().any(|s| s == &marker) {
                f.debug_locals.push(marker.clone());
            }
            if !f.debug_locals.iter().any(|s| s == &method_marker) {
                f.debug_locals.push(method_marker);
            }
        }
        let vmt_symbol = format!("vmt__{}", sanitise_symbol(&cand.name));
        if db.name_for_addr(cand.anchor).is_none()
            && !db.data_symbols.iter().any(|(a, _)| *a == cand.anchor)
        {
            db.data_symbols.push((cand.anchor, vmt_symbol));
        }
    }
    msgs
}
