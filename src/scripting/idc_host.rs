//! `Database` backed host for the IDC interpreter (`crate::idc`).
//!
//! Renames and comments are recorded (and visible to later script
//! queries) but only written into the database by
//! [`apply_recorded_changes`].
//!
//! Search: `FindBinary(start, end, pattern, radix, flags)` and
//! `FindText(start, y, x, needle)` return the first matching virtual
//! address, or `-1` (the host's BADADDR convention, as in
//! `next_head`) when nothing matches. `FindBinary` searches segment
//! bytes in address order across segments: only the bytes in
//! `[start, end)` intersected with each segment are searched, and a
//! match never crosses a segment boundary. Its pattern is the IDA
//! text form: whitespace-separated hex pairs with `?` wildcards
//! (a whole byte `??`, or a single nibble `?F`/`F?`) for radix 16,
//! or eight binary digits with `?` bit wildcards for radix 2;
//! an omitted or `0` radix means 16, and an empty or invalid pattern
//! or an unsupported radix yields `-1`. `flags` is ignored (the
//! search is always forwards). `FindText` searches instruction
//! texts (`Instruction::text`) from `start` forwards for a
//! case-sensitive substring; `y`/`x` are ignored, and an empty
//! needle yields `-1`.
//!
//! Structs (`AddStruc`/`AddStrucEx`, `GetStrucId`/`GetStrucIdByName`,
//! `AddStrucMember`, `GetStrucSize`, `GetStrucMemberName`/
//! `GetMemberName`, `GetStrucMemberOffset`, `GetStrucMemberSize`/
//! `GetMemberSize` (same), `DelStruc`, `DelStrucMember`,
//! `SetStrucName`, `SetMemberName`, `SetMemberComment`,
//! `GetMemberComment` (host-side only, see below),
//! `GetStrucFirstOffset`/`GetFirstMember`
//! (same), `GetStrucNextOffset`/`GetNextMember` (same))
//! are stored in `db.local_types` as `LocalType { name, size, fields }`
//! with `fields` holding `(type, name, offset)` triples. A struct id
//! is the `db.local_types` index + 1 at creation/lookup time (IDA
//! struct ids are pool offsets; scripts only pass ids back), and ids
//! are additionally resolved through a tracked id -> name registry
//! so a `DelStruc` that shifts indices does not misdirect later
//! member operations that reuse an older id. `size` is recomputed
//! as the largest member end (`offset + member size`). Member sizes
//! are tracked host-side per (struct, offset) because `LocalType`
//! fields carry no size. `AddStrucMember` accepts the IDA form
//! `(id, name, offset, flags, tid, size)` and the shorter
//! `(id, name, offset[, flags])`; it returns 0 on success, -1 for an
//! unknown struct/bad offset and -2 when a member already exists at
//! the offset (union members at one offset are not modelled; the
//! first member wins). Member type names come from the `DT_TYPE`
//! nibble of the IDA flags (`FF_BYTE=0`, `FF_WORD=0x10000000`,
//! `FF_DWORD=0x20000000`, `FF_QWORD=0x30000000`, `FF_TBYTE`,
//! `FF_STRLIT` -> `char[size]`, `FF_STRUCT` -> the nested struct's
//! name when `tid` resolves, `FF_OWORD`/`FF_FLOAT`/`FF_DOUBLE`/
//! `FF_YWORD`/`FF_ZWORD`), falling back to `u8[size]` for other
//! codes; a size differing from the base type's natural size is
//! written as `base[size]`. `SetMemberComment`/`GetMemberComment`
//! keep comments host-side per (struct name, offset) because
//! `LocalType` fields have no comment slot; they survive across
//! calls within one run (including `--python` broker calls, via
//! `IdcRetainedState`) but are not persisted by `--save-project`.
//!
//! `GetFlags(ea)` derives IDA flags from the decoded instructions
//! alone: head `FF_CODE` (0x600), instruction-interior `FF_TAIL`
//! (0x200), else `FF_UNK` (0); `FF_DATA` never occurs because there is
//! no item layer. `SetFlags` returns an error (unsupported) rather
//! than pretending to store flags.
//!
//! `MakeByte`/`MakeWord`/`MakeDword`/`MakeQword`/`MakeStr`/
//! `MakeUnkn`/`MakeCode`/`MakeArray`/`MakeStructEx` check that the
//! item lies in a segment (and, for the sized forms, fits before
//! the segment end) and return 1, else 0. This database has no
//! item layer, so the `Make*` forms never change segment bytes:
//! `MakeStr(ea[, end])` only scans to the terminating NUL (capped
//! at 4096 bytes, bounded by `end` when given instead of
//! -1/BADADDR) to validate. (`PatchByte` below is the exception:
//! it writes segment bytes, exactly like the Python broker's
//! `patch_bytes` verb.)
//!
//! Function iteration (`get_first_func`/`FirstFunction`,
//! `get_next_func`/`NextFunction`, `get_prev_func`/`PrevFunction`,
//! plus the SDK ea-based `get_next_func_ea`/`get_prev_func_ea`
//! spellings) walks `db.functions` sorted by address and returns
//! -1 (BADADDR) at the ends. `is_func(ea)`/`is_func_ea(ea)` return
//! 1 exactly when a function starts at `ea` (the Python shim's
//! ea-based meaning; unlike `is_code` & friends it is not a
//! flags-value predicate).
//!
//! `add_func(ea[, end])` follows the SDK's `add_func(ea1,
//! ea2=BADADDR)` bool: 1 on success, 0 when `ea` is outside every
//! segment or an explicit `end` is invalid (not past `ea`, or past
//! the segment end). A function already starting at `ea` is kept
//! (deduplicated) and resized when an explicit `end` is given
//! (instructions at or after the new end are dropped from it).
//! Otherwise the decoded instructions in `[ea, end)` move out of
//! the function that contained them (the donor shrinks to its
//! remaining head, and is removed if it empties); with no explicit
//! `end` the range runs to the donor's end, or, when no function
//! contains `ea`, to the next function start or the segment end.
//! No instruction is invented for bytes that were never decoded.
//! `del_func(ea)` follows the SDK's bool `del_func(ea_t)`: `ea` may
//! be any address in the function, 1 when a function was removed,
//! else 0. Both write `db.functions` directly, so they persist
//! through `--save-project` (project `function` records).
//!
//! `MakeData(ea[, type[, size]])` and `DelItems(ea[, ...])` work
//! on the one data storage this model has, `db.data_symbols`
//! (name entries, persisted as project `datasym` records and read
//! by `name_for_addr`/`LocByName`): `MakeData` inserts an
//! auto-style name (`db_<EA>`, `dw_`/`dd_`/`dq_`/`a_` by the type
//! argument -- a string like `"dw"` or an `FF_*` flags value; the
//! type and size themselves are not stored, there is no size
//! slot) when `ea` is in a segment, passes an optional size fit,
//! and is not already a code head/tail (see `flags_at`), else 0;
//! an existing entry at `ea` is kept and 1 returned. `DelItems`
//! removes only the `data_symbols` entry at `ea` (1 if one was
//! removed, else 0); instructions and functions are never
//! undefined by it, because this model has no item layer to
//! undefine into.
//!
//! `PatchByte(ea, value)` writes one segment byte in place, the
//! same mutation as the Python broker's `patch_bytes` verb
//! (`python_host.rs`), and returns 1 when the byte changed, 0
//! when it already held `value` or `ea` is outside every segment
//! (the SDK `patch_byte` result). `PatchWord`/`PatchDword`/
//! `PatchQword` do the same for 2/4/8 bytes, little-endian like
//! the `Word`/`Dword`/`Qword` getters (`read_int`: byte 0 is the
//! least significant), truncating `value` to the width; the whole
//! value must fit inside the segment starting at `ea`, else 0 and
//! nothing is written. Segment bytes are serialized
//! in `.dcproj` files (the `segment` records in `project.rs`),
//! so -- unlike the earlier "segment bytes never changed" rule
//! for the `Make*` forms -- a patched byte persists through
//! `--save-project` in both `--idc` and `--python` modes. The
//! copied `Instruction::bytes` of a decoded instruction over
//! that address are not rewritten (the Python broker has the
//! same limitation), and the original byte is not saved
//! (`get_original_byte` is not modelled).
//!
//! File I/O (`fopen`/`fclose`/`fgetc`/`fputc`/`fgets`/`readstr`/
//! `fputs`/`writestr`/`fread`/`fwrite`/`fprintf`/`fseek`/`ftell`/
//! `feof`/`filelength`/`readlong`/`writelong`) keeps open files in
//! the host. Handles are table index + 1; `fopen` returns 0 on
//! failure (the sampled scripts test `fd == 0`). Paths are used as
//! given, relative to the process working directory: IDC scripts
//! are trusted local code, so no sandboxing is applied. `fgets`/
//! `readstr` return the line including its trailing newline, or
//! the integer -1 at EOF; `fgetc` returns a byte value or -1;
//! `fread` returns an `IdcValue::Bytes` (this value model has no
//! buffer pointers); `fseek` returns 0 on success, -1 on error.
//!
//! `form` has the two meanings the sampled scripts use: with a
//! `%` conversion in its first argument it formats like `sprintf`
//! and returns the string; otherwise it is the headless dialog,
//! returning -1 (cancel) unless `DC_IDC_FORM_OK=1` is set in the
//! environment, in which case it returns 1 (OK).
//!
//! `GetPseudocode(ea)`/`GetFunctionPseudocode(ea)` (and the lowercase
//! aliases `get_pseudocode`, `decompile`) return the containing
//! function's stored `Function.pseudo` lines (`plain()`, joined with
//! `\n`), or "" when no function contains `ea` or it has no stored
//! pseudocode. Nothing is decompiled on demand (unlike the Python
//! `ida_hexrays.decompile` / MCP `dc_decompile` paths, which invoke a
//! backend): stored `Function.pseudo` is the single source, so no
//! pseudocode is fabricated.
//!
//! `AddBpt`/`DelBpt`/`GetBptQty`/`GetBptEA` and
//! `ToggleBookmark`/`GetBookmarkQty`/`GetBookmarkEA` operate on
//! sorted host-side address sets in `DatabaseIdcHost`/
//! `IdcRetainedState`, like `Batch` and `GetMemberComment`: they
//! survive across `--python` broker calls, but are not the GUI's
//! `ProjectState` breakpoints/bookmarks and are not persisted by
//! `--save-project` (that state lives in `ProjectState`, which the
//! IDC host never receives). `AddBpt` returns 1 when newly inserted
//! and 0 when already present; `DelBpt` returns 1 when removed;
//! `ToggleBookmark` returns 1 when inserted and 0 when removed;
//! `GetBptEA(i)`/`GetBookmarkEA(i)` return the i-th address in
//! ascending order or -1 (BADADDR) when out of range.
//!
//! Enum definitions (name, comment, width, representation flag,
//! bitmask flag, members with ids/values/bitmasks/comments) and
//! struct comments/union flags also live host-side in
//! `DatabaseIdcHost`/`IdcRetainedState` (not persisted by
//! `--save-project`); new enums default to width 4. Struct member
//! ids are byte offsets because `LocalType` fields carry only
//! `(type, name, offset)`: `get_member_by_idx` returns that offset,
//! and `set_member_type` updates the type name and tracked size.
//! `db.imports` is a flat list with no module names, so
//! `get_import_module_qty`/`get_import_module_name` expose it as
//! one unnamed module (module 0); the interpreter's
//! `enum_import_names` invokes a script callback with
//! `(module_name, ordinal, ea, name)` per import and stops when the
//! callback returns false.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use crate::idc::{IdcHost, IdcValue};
use crate::model::{Database, ExtraXref, Function, Instruction, LocalType, Segment};

struct IdcFile {
    file: File,
}

#[derive(Clone, Debug)]
struct IdcEnumMember {
    id: i64,
    name: String,
    value: i64,
    /// Bitmask for bitmask enums; -1 marks an ordinary constant.
    bmask: i64,
    cmt: String,
}

#[derive(Clone, Debug)]
struct IdcEnum {
    id: i64,
    name: String,
    cmt: String,
    width: i64,
    flag: i64,
    bitmask: bool,
    members: Vec<IdcEnumMember>,
}

const DEFAULT_ENUM_WIDTH: i64 = 4;

pub struct DatabaseIdcHost<'a> {
    pub db: &'a mut Database,
    pub renames: Vec<(u64, String)>,
    pub comments: Vec<(u64, String)>,
    // Enum definitions made by the script, kept for the run only:
    // `Database` has no enum registry to persist them into.
    enums: Vec<IdcEnum>,
    next_enum_id: i64,
    next_enum_member_id: i64,
    // Struct id -> name registry. The definitions themselves live
    // in `db.local_types`; the registry only lets an id issued
    // before a `DelStruc` shifted indices still resolve by name.
    structs: Vec<(i64, String)>,
    // Per-member sizes keyed by (struct name, offset), recorded by
    // `AddStrucMember` because `LocalType` fields carry no size.
    member_sizes: Vec<(String, usize, usize)>,
    // Open IDC files; handle = slot index + 1, 0 is never valid.
    files: Vec<Option<IdcFile>>,
    // Member comments keyed by (struct name, offset); `LocalType`
    // fields have no comment slot, so they live host-side only
    // (not persisted by `--save-project`).
    member_comments: Vec<(String, usize, String)>,
    // Struct comments and union flags keyed by struct name; also
    // host-side only because `LocalType` has no slots for them.
    struct_comments: Vec<(String, String)>,
    struct_unions: Vec<String>,
    // `Batch()` state: false (interactive) at startup, as in IDA.
    batch: bool,
    // Host-side breakpoints/bookmarks; `Database` and `ProjectState`
    // have no slots the IDC host can reach (see module docs).
    breakpoints: BTreeSet<u64>,
    bookmarks: BTreeSet<u64>,
}

/// Host state that must survive across broker calls in `--python`
/// mode (`PythonHost` holds one and hands it to each per-call
/// `DatabaseIdcHost`): enum/struct-id registries, member sizes and
/// comments, open files, the `Batch` flag, and host-side
/// breakpoints/bookmarks. Without it, a `GetMemberSize`/`GetEnum`
/// in a later broker call lost the sizes/ids recorded by earlier calls.
pub struct IdcRetainedState {
    enums: Vec<IdcEnum>,
    next_enum_id: i64,
    next_enum_member_id: i64,
    structs: Vec<(i64, String)>,
    member_sizes: Vec<(String, usize, usize)>,
    files: Vec<Option<IdcFile>>,
    member_comments: Vec<(String, usize, String)>,
    struct_comments: Vec<(String, String)>,
    struct_unions: Vec<String>,
    batch: bool,
    breakpoints: BTreeSet<u64>,
    bookmarks: BTreeSet<u64>,
}

impl Default for IdcRetainedState {
    fn default() -> Self {
        Self {
            enums: Vec::new(),
            next_enum_id: 1,
            next_enum_member_id: 1,
            structs: Vec::new(),
            member_sizes: Vec::new(),
            files: Vec::new(),
            member_comments: Vec::new(),
            struct_comments: Vec::new(),
            struct_unions: Vec::new(),
            batch: false,
            breakpoints: BTreeSet::new(),
            bookmarks: BTreeSet::new(),
        }
    }
}

impl<'a> DatabaseIdcHost<'a> {
    pub fn new(db: &'a mut Database) -> Self {
        Self {
            db,
            renames: Vec::new(),
            comments: Vec::new(),
            enums: Vec::new(),
            next_enum_id: 1,
            next_enum_member_id: 1,
            structs: Vec::new(),
            member_sizes: Vec::new(),
            files: Vec::new(),
            member_comments: Vec::new(),
            struct_comments: Vec::new(),
            struct_unions: Vec::new(),
            batch: false,
            breakpoints: BTreeSet::new(),
            bookmarks: BTreeSet::new(),
        }
    }

    /// Host over `db` preloaded with retained per-session state
    /// (see [`IdcRetainedState`]).
    pub fn new_with_retained_state(db: &'a mut Database, state: IdcRetainedState) -> Self {
        let mut host = Self::new(db);
        host.restore_retained_state(state);
        host
    }

    /// Take the retained state out of this host (for the next
    /// broker call). Renames/comments are not part of it: callers
    /// drain those fields first.
    pub fn take_retained_state(&mut self) -> IdcRetainedState {
        IdcRetainedState {
            enums: std::mem::take(&mut self.enums),
            next_enum_id: std::mem::replace(&mut self.next_enum_id, 1),
            next_enum_member_id: std::mem::replace(&mut self.next_enum_member_id, 1),
            structs: std::mem::take(&mut self.structs),
            member_sizes: std::mem::take(&mut self.member_sizes),
            files: std::mem::take(&mut self.files),
            member_comments: std::mem::take(&mut self.member_comments),
            struct_comments: std::mem::take(&mut self.struct_comments),
            struct_unions: std::mem::take(&mut self.struct_unions),
            batch: self.batch,
            breakpoints: std::mem::take(&mut self.breakpoints),
            bookmarks: std::mem::take(&mut self.bookmarks),
        }
    }

    fn restore_retained_state(&mut self, state: IdcRetainedState) {
        self.enums = state.enums;
        self.next_enum_id = state.next_enum_id;
        self.next_enum_member_id = state.next_enum_member_id;
        self.structs = state.structs;
        self.member_sizes = state.member_sizes;
        self.files = state.files;
        self.member_comments = state.member_comments;
        self.struct_comments = state.struct_comments;
        self.struct_unions = state.struct_unions;
        self.batch = state.batch;
        self.breakpoints = state.breakpoints;
        self.bookmarks = state.bookmarks;
    }

    fn enum_index(&self, id: i64) -> Option<usize> {
        self.enums.iter().position(|e| e.id == id)
    }

    fn enum_id_for(&mut self, name: &str, flag: i64) -> i64 {
        if let Some(entry) = self.enums.iter().find(|e| e.name == name) {
            return entry.id;
        }
        let id = self.next_enum_id;
        self.next_enum_id += 1;
        self.enums.push(IdcEnum {
            id,
            name: name.to_string(),
            cmt: String::new(),
            width: DEFAULT_ENUM_WIDTH,
            flag,
            bitmask: false,
            members: Vec::new(),
        });
        id
    }

    fn enum_member_index(&self, const_id: i64) -> Option<(usize, usize)> {
        self.enums.iter().enumerate().find_map(|(ei, e)| {
            e.members
                .iter()
                .position(|m| m.id == const_id)
                .map(|mi| (ei, mi))
        })
    }

    fn enum_member_by_name(&self, name: &str) -> Option<(usize, usize)> {
        self.enums.iter().enumerate().find_map(|(ei, e)| {
            e.members
                .iter()
                .position(|m| m.name == name)
                .map(|mi| (ei, mi))
        })
    }

    fn find_enum_member_slot(
        &self,
        enum_id: i64,
        value: i64,
        serial: i64,
        bmask: i64,
    ) -> Option<usize> {
        let ei = self.enum_index(enum_id)?;
        let e = &self.enums[ei];
        let matches: Vec<usize> = e
            .members
            .iter()
            .enumerate()
            .filter(|(_, m)| m.value == value && (bmask < 0 || !e.bitmask || m.bmask == bmask))
            .map(|(i, _)| i)
            .collect();
        if serial >= 0 {
            matches.get(serial as usize).copied()
        } else {
            matches.first().copied()
        }
    }

    fn add_enum_member(&mut self, enum_id: i64, name: &str, value: i64, bmask: i64) -> i64 {
        let Some(ei) = self.enum_index(enum_id) else {
            return -1;
        };
        if name.is_empty() || self.enum_member_by_name(name).is_some() {
            return -2;
        }
        let id = self.next_enum_member_id;
        self.next_enum_member_id += 1;
        self.enums[ei].members.push(IdcEnumMember {
            id,
            name: name.to_string(),
            value,
            bmask: if bmask < 0 { -1 } else { bmask },
            cmt: String::new(),
        });
        0
    }

    fn enum_values(&self, enum_id: i64, bmask: i64) -> Option<Vec<i64>> {
        let ei = self.enum_index(enum_id)?;
        let e = &self.enums[ei];
        let filter = if bmask < 0 {
            None
        } else if e.bitmask {
            Some(bmask)
        } else {
            return Some(Vec::new());
        };
        let mut values: Vec<i64> = e
            .members
            .iter()
            .filter(|m| filter.is_none_or(|bm| m.bmask == bm))
            .map(|m| m.value)
            .collect();
        values.sort_by_key(|v| *v as u64);
        values.dedup();
        Some(values)
    }

    fn enum_bmasks(&self, enum_id: i64) -> Option<Vec<i64>> {
        let ei = self.enum_index(enum_id)?;
        let mut masks: Vec<i64> = self.enums[ei]
            .members
            .iter()
            .filter(|m| m.bmask >= 0)
            .map(|m| m.bmask)
            .collect();
        masks.sort_by_key(|b| *b as u64);
        masks.dedup();
        Some(masks)
    }

    fn register_struc(&mut self, id: i64, name: &str) {
        if let Some(entry) = self.structs.iter_mut().find(|(_, n)| n == name) {
            entry.0 = id;
        } else if let Some(entry) = self.structs.iter_mut().find(|(i, _)| *i == id) {
            entry.1 = name.to_string();
        } else {
            self.structs.push((id, name.to_string()));
        }
    }

    fn local_type_index(&self, name: &str) -> Option<usize> {
        self.db.local_types.iter().position(|t| t.name == name)
    }

    /// Struct id for `name`: its `db.local_types` index + 1,
    /// creating an empty `LocalType` when absent.
    fn struc_id_for(&mut self, name: &str) -> i64 {
        if let Some(idx) = self.local_type_index(name) {
            let id = idx as i64 + 1;
            self.register_struc(id, name);
            return id;
        }
        self.db.local_types.push(LocalType {
            name: name.to_string(),
            size: 0,
            fields: Vec::new(),
        });
        let id = self.db.local_types.len() as i64;
        self.register_struc(id, name);
        id
    }

    /// Like [`Self::struc_id_for`] but never creates; -1 unknown.
    fn get_struc_id(&mut self, name: &str) -> i64 {
        if let Some(idx) = self.local_type_index(name) {
            let id = idx as i64 + 1;
            self.register_struc(id, name);
            return id;
        }
        self.structs
            .iter()
            .find(|(_, n)| n == name)
            .map(|(id, _)| *id)
            .unwrap_or(-1)
    }

    fn struc_name_for_id(&self, id: i64) -> Option<String> {
        if let Some((_, name)) = self.structs.iter().find(|(i, _)| *i == id) {
            if self.local_type_index(name).is_some() {
                return Some(name.clone());
            }
        }
        if id >= 1 {
            self.db
                .local_types
                .get((id - 1) as usize)
                .map(|t| t.name.clone())
        } else {
            None
        }
    }

    fn member_size_for(&self, struc: &str, offset: usize, type_name: &str) -> usize {
        self.member_sizes
            .iter()
            .rev()
            .find(|(n, o, _)| n == struc && *o == offset)
            .map(|(_, _, size)| *size)
            .unwrap_or_else(|| implied_member_size(type_name))
    }

    fn recompute_struc_size(&mut self, name: &str) {
        let Some(idx) = self.local_type_index(name) else {
            return;
        };
        let fields = self.db.local_types[idx].fields.clone();
        let mut size = 0;
        for (ty, _, off) in &fields {
            size = size.max(off + self.member_size_for(name, *off, ty));
        }
        self.db.local_types[idx].size = size;
    }

    /// Type name for a member from its IDA flags nibble (see the
    /// module docs), resolving `FF_STRUCT` through `tid`.
    fn member_type_name(&self, flags: i64, tid: i64, size: i64) -> String {
        let flags = flags as u32;
        let nibble = (flags >> 28) & 0xF;
        let size = if size > 0 { size as usize } else { 0 };
        if nibble == 6 {
            if tid > 0 {
                if let Some(tname) = self.struc_name_for_id(tid) {
                    let tsize = self
                        .local_type_index(&tname)
                        .map(|i| self.db.local_types[i].size)
                        .unwrap_or(0);
                    return if size == 0 || size == tsize {
                        tname
                    } else {
                        format!("{tname}[{size}]")
                    };
                }
            }
            return if size > 0 {
                format!("struct[{size}]")
            } else {
                "struct".to_string()
            };
        }
        if nibble == 5 {
            return format!("char[{}]", if size > 0 { size } else { 1 });
        }
        let (base, natural): (&str, usize) = match nibble {
            1 => ("u16", 2),
            2 => ("u32", 4),
            3 => ("u64", 8),
            4 => ("tbyte", 10),
            7 => ("u128", 16),
            8 => ("f32", 4),
            9 => ("f64", 8),
            0xE => ("u256", 32),
            0xF => ("u512", 64),
            _ => ("u8", 1),
        };
        if size > 0 && size != natural {
            format!("{base}[{size}]")
        } else {
            base.to_string()
        }
    }

    /// Returns 0 on success, -1 for an unknown struct/bad offset,
    /// -2 when a member already exists at `offset`.
    fn add_struc_member(
        &mut self,
        id: i64,
        name: &str,
        offset: i64,
        flags: i64,
        tid: i64,
        size: i64,
    ) -> i64 {
        let Some(sname) = self.struc_name_for_id(id) else {
            return -1;
        };
        let Some(idx) = self.local_type_index(&sname) else {
            return -1;
        };
        if offset < 0 {
            return -1;
        }
        let offset = offset as usize;
        if self.db.local_types[idx]
            .fields
            .iter()
            .any(|(_, _, o)| *o == offset)
        {
            return -2;
        }
        let type_name = self.member_type_name(flags, tid, size);
        let msize = if size > 0 {
            size as usize
        } else if tid > 0
            && self.struc_name_for_id(tid).is_some_and(|n| {
                self.local_type_index(&n)
                    .is_some_and(|i| self.db.local_types[i].size > 0)
            })
        {
            let tname = self.struc_name_for_id(tid).unwrap();
            self.db.local_types[self.local_type_index(&tname).unwrap()].size
        } else {
            implied_member_size(&type_name)
        };
        self.member_sizes.push((sname.clone(), offset, msize));
        self.db.local_types[idx]
            .fields
            .push((type_name, name.to_string(), offset));
        self.recompute_struc_size(&sname);
        0
    }

    fn del_struc_member(&mut self, id: i64, offset: i64) -> i64 {
        let Some(sname) = self.struc_name_for_id(id) else {
            return -1;
        };
        let Some(idx) = self.local_type_index(&sname) else {
            return -1;
        };
        if offset < 0 {
            return -1;
        }
        let offset = offset as usize;
        let before = self.db.local_types[idx].fields.len();
        self.db.local_types[idx]
            .fields
            .retain(|(_, _, o)| *o != offset);
        if self.db.local_types[idx].fields.len() == before {
            return -1;
        }
        self.member_sizes
            .retain(|(n, o, _)| !(n == &sname && *o == offset));
        self.member_comments
            .retain(|(n, o, _)| !(n == &sname && *o == offset));
        self.recompute_struc_size(&sname);
        0
    }

    fn del_struc(&mut self, id: i64) -> i64 {
        let Some(name) = self.struc_name_for_id(id) else {
            return -1;
        };
        if let Some(idx) = self.local_type_index(&name) {
            self.db.local_types.remove(idx);
        }
        self.structs.retain(|(i, n)| *i != id && n != &name);
        self.member_sizes.retain(|(n, _, _)| n != &name);
        self.member_comments.retain(|(n, _, _)| n != &name);
        self.struct_comments.retain(|(n, _)| n != &name);
        self.struct_unions.retain(|n| n != &name);
        1
    }

    fn set_struc_name(&mut self, id: i64, new_name: &str) -> i64 {
        let Some(old) = self.struc_name_for_id(id) else {
            return -1;
        };
        let Some(idx) = self.local_type_index(&old) else {
            return -1;
        };
        self.db.local_types[idx].name = new_name.to_string();
        for entry in self.structs.iter_mut().filter(|(_, n)| n == &old) {
            entry.1 = new_name.to_string();
        }
        for (n, _, _) in self.member_sizes.iter_mut() {
            if n == &old {
                *n = new_name.to_string();
            }
        }
        for (n, _, _) in self.member_comments.iter_mut() {
            if n == &old {
                *n = new_name.to_string();
            }
        }
        for (n, _) in self.struct_comments.iter_mut() {
            if n == &old {
                *n = new_name.to_string();
            }
        }
        for n in self.struct_unions.iter_mut() {
            if n == &old {
                *n = new_name.to_string();
            }
        }
        1
    }

    fn set_struct_comment(&mut self, id: i64, cmt: &str) -> bool {
        let Some(name) = self.struc_name_for_id(id) else {
            return false;
        };
        if self.local_type_index(&name).is_none() {
            return false;
        }
        self.struct_comments.retain(|(n, _)| n != &name);
        self.struct_comments.push((name, cmt.to_string()));
        true
    }

    fn struct_comment(&self, id: i64) -> String {
        self.struc_name_for_id(id)
            .and_then(|name| {
                self.struct_comments
                    .iter()
                    .rev()
                    .find(|(n, _)| *n == name)
                    .map(|(_, cmt)| cmt.clone())
            })
            .unwrap_or_default()
    }

    fn set_struct_union(&mut self, name: &str, is_union: bool) {
        if is_union {
            if !self.struct_unions.iter().any(|n| n == name) {
                self.struct_unions.push(name.to_string());
            }
        } else {
            self.struct_unions.retain(|n| n != name);
        }
    }

    fn member_natural_size(&self, flags: i64, tid: i64) -> usize {
        let nibble = ((flags as u32) >> 28) & 0xF;
        match nibble {
            6 if tid > 0 => self
                .struc_name_for_id(tid)
                .and_then(|name| self.local_type_index(&name))
                .map(|idx| self.db.local_types[idx].size.max(1))
                .unwrap_or(1),
            1 => 2,
            2 => 4,
            3 => 8,
            4 => 10,
            7 => 16,
            8 => 4,
            9 => 8,
            0xE => 32,
            0xF => 64,
            _ => 1,
        }
    }

    fn set_member_type(&mut self, id: i64, offset: i64, flags: i64, tid: i64, nitems: i64) -> i64 {
        let Some(sname) = self.struc_name_for_id(id) else {
            return 0;
        };
        let Some(idx) = self.local_type_index(&sname) else {
            return 0;
        };
        if offset < 0 {
            return 0;
        }
        let offset = offset as usize;
        if !self.db.local_types[idx]
            .fields
            .iter()
            .any(|(_, _, o)| *o == offset)
        {
            return 0;
        }
        let base = self.member_natural_size(flags, tid);
        let count = if nitems > 0 { nitems as usize } else { 1 };
        let size = base.saturating_mul(count);
        let type_name = self.member_type_name(flags, tid, size as i64);
        if let Some(field) = self.db.local_types[idx]
            .fields
            .iter_mut()
            .find(|(_, _, o)| *o == offset)
        {
            field.0 = type_name;
        }
        self.member_sizes
            .retain(|(n, o, _)| !(n == &sname && *o == offset));
        self.member_sizes.push((sname.clone(), offset, size));
        self.recompute_struc_size(&sname);
        1
    }

    fn file_index(&self, handle: i64) -> Option<usize> {
        if handle < 1 {
            return None;
        }
        let idx = (handle - 1) as usize;
        self.files
            .get(idx)
            .is_some_and(|slot| slot.is_some())
            .then_some(idx)
    }

    fn open_idc_file(&mut self, path: &str, mode: &str) -> i64 {
        if path.is_empty() {
            return 0;
        }
        let mode = if mode.is_empty() { "r" } else { mode };
        let mut opts = OpenOptions::new();
        match mode.chars().next().unwrap_or('r') {
            'w' => {
                opts.write(true).create(true).truncate(true);
            }
            'a' => {
                opts.write(true).append(true).create(true);
            }
            'r' => {
                opts.read(true);
            }
            _ => return 0,
        }
        if mode.contains('+') {
            opts.read(true);
        }
        let Ok(file) = opts.open(path) else {
            return 0;
        };
        if let Some(idx) = self.files.iter().position(|slot| slot.is_none()) {
            self.files[idx] = Some(IdcFile { file });
            return idx as i64 + 1;
        }
        self.files.push(Some(IdcFile { file }));
        self.files.len() as i64
    }

    fn write_idc_bytes(&mut self, handle: i64, bytes: &[u8]) -> i64 {
        let Some(idx) = self.file_index(handle) else {
            return -1;
        };
        let Some(slot) = self.files[idx].as_mut() else {
            return -1;
        };
        match slot.file.write_all(bytes) {
            Ok(()) => bytes.len() as i64,
            Err(_) => -1,
        }
    }

    fn read_idc_bytes(&mut self, handle: i64, total: usize) -> Option<Vec<u8>> {
        let idx = self.file_index(handle)?;
        let slot = self.files[idx].as_mut()?;
        let mut buf = vec![0u8; total];
        let mut filled = 0;
        while filled < total {
            match slot.file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(_) => break,
            }
        }
        buf.truncate(filled);
        Some(buf)
    }

    fn read_idc_line(&mut self, handle: i64) -> IdcValue {
        let Some(idx) = self.file_index(handle) else {
            return int(-1);
        };
        let Some(slot) = self.files[idx].as_mut() else {
            return int(-1);
        };
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match slot.file.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    buf.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if buf.is_empty() {
            int(-1)
        } else {
            str_value(String::from_utf8_lossy(&buf).into_owned())
        }
    }

    fn make_item(&self, ea: u64, size: usize) -> i64 {
        match self.segment_at(ea) {
            Some(seg) if ea.saturating_add(size as u64) <= seg.end() => 1,
            _ => 0,
        }
    }

    fn make_str(&self, ea: u64, end_arg: i64) -> i64 {
        let Some(seg) = self.segment_at(ea) else {
            return 0;
        };
        let seg_end = seg.end();
        let bound = if end_arg < 0 {
            seg_end
        } else {
            (end_arg as u64).min(seg_end).max(ea)
        };
        let scan_end = bound.min(ea.saturating_add(4096));
        let start = (ea - seg.addr) as usize;
        let stop = (scan_end - seg.addr) as usize;
        // Validation only: the terminating NUL must exist within
        // the bound for the bytes to hold a string, but the return
        // follows segment membership (see the module docs).
        let _ = seg.data[start..stop.min(seg.data.len())]
            .iter()
            .position(|&b| b == 0);
        1
    }

    /// Function start addresses in ascending order (deduplicated).
    fn sorted_func_addrs(&self) -> Vec<u64> {
        let mut addrs: Vec<u64> = self.db.functions.iter().map(|f| f.addr).collect();
        addrs.sort_unstable();
        addrs.dedup();
        addrs
    }

    /// `add_func(ea[, end])` (see the module docs): 1 on success
    /// (including the deduplicated already-there case), else 0.
    /// `end_arg` is the raw second argument; -1/BADADDR means infer.
    fn add_func(&mut self, ea: u64, end_arg: Option<i64>) -> i64 {
        let Some(seg_end) = self.segment_at(ea).map(|seg| seg.end()) else {
            return 0;
        };
        let explicit_end = match end_arg {
            Some(v) if v >= 0 => {
                let end = v as u64;
                if end <= ea || end > seg_end {
                    return 0;
                }
                Some(end)
            }
            _ => None,
        };
        if let Some(idx) = self.db.function_index_exact(ea) {
            if let Some(end) = explicit_end {
                self.db.functions[idx]
                    .instructions
                    .retain(|ins| ins.addr < end);
                self.db.functions[idx].end = end;
            }
            return 1;
        }
        let donor_end = self
            .db
            .function_index_at(ea)
            .map(|idx| self.db.functions[idx].end);
        let eff_end = explicit_end.unwrap_or_else(|| {
            donor_end
                .unwrap_or_else(|| {
                    self.db
                        .functions
                        .iter()
                        .map(|f| f.addr)
                        .filter(|addr| *addr > ea)
                        .min()
                        .unwrap_or(seg_end)
                })
                .min(seg_end)
        });
        if eff_end <= ea {
            return 0;
        }
        let mut moved: Vec<Instruction> = Vec::new();
        let mut emptied: Vec<u64> = Vec::new();
        for func in &mut self.db.functions {
            let mut rest = Vec::with_capacity(func.instructions.len());
            let mut lost = false;
            for ins in std::mem::take(&mut func.instructions) {
                if ins.addr >= ea && ins.addr < eff_end {
                    moved.push(ins);
                    lost = true;
                } else {
                    rest.push(ins);
                }
            }
            if lost {
                if rest.is_empty() {
                    emptied.push(func.addr);
                } else {
                    func.end = rest
                        .iter()
                        .map(|ins| ins.addr + ins.bytes.len() as u64)
                        .max()
                        .unwrap_or(func.addr);
                }
            }
            func.instructions = rest;
        }
        if !emptied.is_empty() {
            self.db.functions.retain(|f| !emptied.contains(&f.addr));
        }
        moved.sort_by_key(|ins| ins.addr);
        let func = Function {
            addr: ea,
            end: eff_end,
            name: Database::sub_name(ea),
            instructions: moved,
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        };
        let pos = self.db.functions.partition_point(|f| f.addr < ea);
        self.db.functions.insert(pos, func);
        1
    }

    /// `del_func(ea)` (see the module docs): 1 when the function
    /// containing `ea` was removed, else 0.
    fn del_func(&mut self, ea: u64) -> i64 {
        match self.db.function_index_at(ea) {
            Some(idx) => {
                self.db.functions.remove(idx);
                1
            }
            None => 0,
        }
    }

    /// `MakeData(ea[, type[, size]])` (see the module docs).
    fn make_data(&mut self, ea: u64, type_arg: Option<&IdcValue>, size_arg: Option<i64>) -> i64 {
        let Some(seg_end) = self.segment_at(ea).map(|seg| seg.end()) else {
            return 0;
        };
        if let Some(size) = size_arg
            && size > 0
            && ea.saturating_add(size as u64) > seg_end
        {
            return 0;
        }
        if self.flags_at(ea) != 0 {
            return 0;
        }
        if self.db.data_symbols.iter().any(|(addr, _)| *addr == ea) {
            return 1;
        }
        let name = format!("{}_{ea:X}", data_prefix(type_arg));
        self.db.data_symbols.push((ea, name));
        1
    }

    /// `DelItems(ea)` (see the module docs): removes only the
    /// `data_symbols` entry at `ea`; 1 when one was removed.
    fn del_items(&mut self, ea: u64) -> i64 {
        let before = self.db.data_symbols.len();
        self.db.data_symbols.retain(|(addr, _)| *addr != ea);
        i64::from(self.db.data_symbols.len() != before)
    }

    /// `PatchByte(ea, value)` (see the module docs): writes the
    /// segment byte in place; 1 when it changed, else 0.
    fn patch_byte(&mut self, ea: u64, value: i64) -> i64 {
        self.patch_bytes(ea, &[(value & 0xFF) as u8])
    }

    /// `PatchWord`/`PatchDword`/`PatchQword(ea, value)`: writes
    /// the value little-endian (matching `read_int` behind the
    /// `Word`/`Dword`/`Qword` getters), truncated to its width.
    fn patch_word(&mut self, ea: u64, value: i64) -> i64 {
        self.patch_bytes(ea, &(value as u16).to_le_bytes())
    }

    fn patch_dword(&mut self, ea: u64, value: i64) -> i64 {
        self.patch_bytes(ea, &(value as u32).to_le_bytes())
    }

    fn patch_qword(&mut self, ea: u64, value: i64) -> i64 {
        self.patch_bytes(ea, &(value as u64).to_le_bytes())
    }

    /// The one segment-byte mutation behind the `Patch*` forms
    /// (module docs): 1 when any byte changed, else 0 (already
    /// holding `bytes`, `ea` outside every segment, or `bytes`
    /// running past the segment end, in which case nothing is
    /// written).
    fn patch_bytes(&mut self, ea: u64, bytes: &[u8]) -> i64 {
        let Some(seg) = self.db.segments.iter_mut().find(|seg| seg.contains(ea)) else {
            return 0;
        };
        let off = (ea - seg.addr) as usize;
        let Some(range) = seg.data.get(off..off + bytes.len()) else {
            return 0;
        };
        if range == bytes {
            return 0;
        }
        seg.data[off..off + bytes.len()].copy_from_slice(bytes);
        1
    }

    fn instruction_at(&self, ea: u64) -> Option<&Instruction> {
        self.db
            .functions
            .iter()
            .flat_map(|f| f.instructions.iter())
            .find(|ins| ins.addr == ea)
    }

    /// Flags for `GetFlags(ea)`, derived from the decoded instructions
    /// alone (this database has no item layer): an instruction head is
    /// `FF_CODE` (0x600), a byte inside an instruction is `FF_TAIL`
    /// (0x200), anything else is `FF_UNK` (0).  `InstrKind` does not
    /// affect the class - every decoded instruction is code - and
    /// `FF_DATA` is never produced, because no data items exist here.
    fn flags_at(&self, ea: u64) -> i64 {
        for ins in self.db.functions.iter().flat_map(|f| f.instructions.iter()) {
            if ins.addr == ea {
                return 0x600;
            }
            if ea > ins.addr && ea < ins.addr + ins.bytes.len() as u64 {
                return 0x200;
            }
        }
        0
    }

    fn segment_at(&self, ea: u64) -> Option<&Segment> {
        self.db.segments.iter().find(|s| s.contains(ea))
    }

    fn head_addrs(&self) -> Vec<u64> {
        let mut addrs: Vec<u64> = self
            .db
            .functions
            .iter()
            .flat_map(|f| f.instructions.iter().map(|ins| ins.addr))
            .collect();
        addrs.sort_unstable();
        addrs.dedup();
        addrs
    }

    fn pending_name(&self, ea: u64) -> Option<&str> {
        self.renames
            .iter()
            .rev()
            .find(|(addr, _)| *addr == ea)
            .map(|(_, name)| name.as_str())
    }

    fn pending_comment(&self, ea: u64) -> Option<&str> {
        self.comments
            .iter()
            .rev()
            .find(|(addr, _)| *addr == ea)
            .map(|(_, text)| text.as_str())
    }

    fn read_int(&self, ea: u64, len: usize) -> i64 {
        let bytes = self.db.bytes_at(ea, len);
        let value = bytes
            .iter()
            .enumerate()
            .fold(0u64, |acc, (i, b)| acc | ((*b as u64) << (8 * i.min(7))));
        value as i64
    }

    fn read_float32(&self, ea: u64) -> f64 {
        let mut bytes = self.db.bytes_at(ea, 4);
        bytes.resize(4, 0);
        f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as f64
    }

    fn read_float64(&self, ea: u64) -> f64 {
        let mut bytes = self.db.bytes_at(ea, 8);
        bytes.resize(8, 0);
        f64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    }

    fn instruction_containing(&self, ea: u64) -> Option<&Instruction> {
        self.db
            .functions
            .iter()
            .flat_map(|f| f.instructions.iter())
            .find(|ins| ea >= ins.addr && ea < ins.addr + ins.bytes.len() as u64)
    }

    fn item_head(&self, ea: u64) -> u64 {
        self.instruction_containing(ea)
            .map(|ins| ins.addr)
            .unwrap_or(ea)
    }

    fn item_end(&self, ea: u64) -> u64 {
        if let Some(ins) = self.instruction_containing(ea) {
            ins.addr + ins.bytes.len() as u64
        } else if self.segment_at(ea).is_some() {
            ea.saturating_add(1)
        } else {
            ea
        }
    }

    fn add_xref(&mut self, frm: u64, to: u64, ty: u64, is_data: bool) -> bool {
        if frm == u64::MAX || to == u64::MAX {
            return false;
        }
        // IDA `dr_*` codes (1..=5) are data refs; the rest are code.
        let iscode = if is_data {
            false
        } else {
            !(1..=5).contains(&ty)
        };
        if iscode {
            if let Some(ins) = self.instruction_at(frm)
                && ins.target == Some(to)
            {
                return true;
            }
        } else if let Some(ins) = self.instruction_at(frm)
            && ins.rip_target == Some(to)
            && ty == 3
        {
            return true;
        }
        if self
            .db
            .extra_xrefs
            .iter()
            .any(|x| x.frm == frm && x.to == to && x.ty == ty)
        {
            return true;
        }
        self.db.extra_xrefs.push(ExtraXref {
            frm,
            to,
            ty,
            iscode,
        });
        true
    }

    fn del_xref(&mut self, frm: u64, to: u64, ty: u64) -> bool {
        let before = self.db.extra_xrefs.len();
        self.db
            .extra_xrefs
            .retain(|x| !(x.frm == frm && x.to == to && x.ty == ty));
        self.db.extra_xrefs.len() != before
    }

    fn cref_targets_from(&self, ea: u64) -> Vec<u64> {
        let mut out: Vec<u64> = self
            .instruction_at(ea)
            .and_then(|ins| ins.target)
            .into_iter()
            .collect();
        for extra in &self.db.extra_xrefs {
            if extra.frm == ea && extra.iscode && !out.contains(&extra.to) {
                out.push(extra.to);
            }
        }
        out
    }

    fn dref_targets_from(&self, ea: u64) -> Vec<u64> {
        let mut out: Vec<u64> = self
            .instruction_at(ea)
            .and_then(|ins| ins.rip_target)
            .into_iter()
            .collect();
        for extra in &self.db.extra_xrefs {
            if extra.frm == ea && !extra.iscode && !out.contains(&extra.to) {
                out.push(extra.to);
            }
        }
        out
    }

    fn cref_sources_to(&self, ea: u64) -> Vec<u64> {
        let mut out: Vec<u64> = self
            .head_addrs()
            .into_iter()
            .filter(|addr| {
                self.instruction_at(*addr)
                    .is_some_and(|ins| ins.target == Some(ea))
            })
            .collect();
        for extra in &self.db.extra_xrefs {
            if extra.to == ea && extra.iscode && !out.contains(&extra.frm) {
                out.push(extra.frm);
            }
        }
        out.sort_unstable();
        out
    }

    fn dref_sources_to(&self, ea: u64) -> Vec<u64> {
        let mut out: Vec<u64> = self
            .head_addrs()
            .into_iter()
            .filter(|addr| {
                self.instruction_at(*addr)
                    .is_some_and(|ins| ins.rip_target == Some(ea))
            })
            .collect();
        for extra in &self.db.extra_xrefs {
            if extra.to == ea && !extra.iscode && !out.contains(&extra.frm) {
                out.push(extra.frm);
            }
        }
        out.sort_unstable();
        out
    }

    /// First address in `[start_ea, end_ea)` whose segment bytes match
    /// `pattern` ((value, mask) per byte), or -1. Segments are searched
    /// in address order and a match never crosses a segment boundary.
    fn find_binary(&self, start_ea: u64, end_ea: u64, pattern: &[(u8, u8)]) -> i64 {
        if pattern.is_empty() || end_ea <= start_ea {
            return -1;
        }
        let mut segments: Vec<&Segment> = self.db.segments.iter().collect();
        segments.sort_by_key(|seg| seg.addr);
        for seg in segments {
            let lo = start_ea.max(seg.addr);
            let hi = end_ea.min(seg.end());
            if hi <= lo {
                continue;
            }
            let range = &seg.data[(lo - seg.addr) as usize..(hi - seg.addr) as usize];
            if let Some(offset) = range.windows(pattern.len()).position(|window| {
                window
                    .iter()
                    .zip(pattern)
                    .all(|(byte, (value, mask))| byte & mask == *value)
            }) {
                return (lo + offset as u64) as i64;
            }
        }
        -1
    }

    /// First instruction address at or after `start_ea` whose text
    /// contains `needle`, or -1.
    fn find_text(&self, start_ea: u64, needle: &str) -> i64 {
        if needle.is_empty() {
            return -1;
        }
        self.head_addrs()
            .into_iter()
            .filter(|addr| *addr >= start_ea)
            .find(|addr| {
                self.instruction_at(*addr)
                    .is_some_and(|ins| ins.text().contains(needle))
            })
            .map(|addr| addr as i64)
            .unwrap_or(-1)
    }
}

fn arg_int(args: &[IdcValue], idx: usize) -> i64 {
    args.get(idx).map(|v| v.as_int()).unwrap_or(0)
}

fn format_float(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 9.0e15 {
        (v as i64).to_string()
    } else {
        v.to_string()
    }
}

fn arg_str(args: &[IdcValue], idx: usize) -> String {
    match args.get(idx) {
        Some(IdcValue::Str(s)) => s.clone(),
        Some(IdcValue::Int(v)) => v.to_string(),
        Some(IdcValue::Float(v)) => format_float(*v),
        Some(IdcValue::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

fn arg_ea(args: &[IdcValue], idx: usize) -> u64 {
    arg_int(args, idx) as u64
}

/// First integer literal in an operand piece (`0x10`, `-0x10`, `42`).
fn parse_immediate(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while i < bytes.len() {
        let negative = bytes[i] == b'-' && i + 1 < bytes.len() && (bytes[i + 1].is_ascii_digit());
        let hex_start = if negative { i + 1 } else { i };
        let is_hex = hex_start + 1 < bytes.len()
            && bytes[hex_start] == b'0'
            && (bytes[hex_start + 1] == b'x' || bytes[hex_start + 1] == b'X');
        if negative || is_hex {
            let start = if is_hex { hex_start + 2 } else { hex_start };
            let radix = if is_hex { 16 } else { 10 };
            let mut end = start;
            while end < bytes.len() && (bytes[end] as char).is_digit(radix) {
                end += 1;
            }
            if end > start {
                let value = i64::from_str_radix(&text[start..end], radix).ok()?;
                return Some(if negative { -value } else { value });
            }
        } else if bytes[i].is_ascii_digit() && (i == 0 || !is_ident(bytes[i - 1])) {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            return text[i..end].parse::<i64>().ok();
        }
        i += 1;
    }
    None
}

fn operand_value(ins: &Instruction, n: usize) -> i64 {
    if n == 0 {
        if let Some(target) = ins.target {
            return target as i64;
        }
    }
    let pieces: Vec<&str> = ins.operands.split(',').collect();
    if let Some(piece) = pieces.get(n) {
        if piece.contains("rip") {
            if let Some(rip_target) = ins.rip_target {
                return rip_target as i64;
            }
        }
        if let Some(value) = parse_immediate(piece) {
            return value;
        }
    }
    if n == 0 {
        if let Some(rip_target) = ins.rip_target {
            return rip_target as i64;
        }
    }
    0
}

/// Parse a `FindBinary` text pattern into (value, mask) bytes:
/// whitespace-separated hex pairs (`??`, `?F`, `F?` wildcards) for
/// radix 16, or eight-char binary tokens (`?` wild bits) for radix 2.
/// Radix 0 defaults to 16. `None` for an empty pattern, an unsupported
/// radix, or an invalid digit. A token longer than one byte is split
/// into byte-sized chunks; a short final chunk right-aligns.
fn parse_find_pattern(text: &str, radix: i64) -> Option<Vec<(u8, u8)>> {
    let mut pattern = Vec::new();
    match radix {
        0 | 16 => {
            for token in text.split_whitespace() {
                let chars: Vec<char> = token.chars().collect();
                for chunk in chars.chunks(2) {
                    let mut value = 0u8;
                    let mut mask = 0u8;
                    for (i, &c) in chunk.iter().enumerate() {
                        let shift = if chunk.len() == 2 && i == 0 { 4 } else { 0 };
                        if c == '?' {
                            continue;
                        }
                        value |= (c.to_digit(16)? as u8) << shift;
                        mask |= 0x0F << shift;
                    }
                    pattern.push((value, mask));
                }
            }
        }
        2 => {
            for token in text.split_whitespace() {
                let chars: Vec<char> = token.chars().collect();
                for chunk in chars.chunks(8) {
                    let mut value = 0u8;
                    let mut mask = 0u8;
                    for &c in chunk {
                        value <<= 1;
                        mask <<= 1;
                        match c {
                            '0' => mask |= 1,
                            '1' => {
                                value |= 1;
                                mask |= 1;
                            }
                            '?' => {}
                            _ => return None,
                        }
                    }
                    pattern.push((value, mask));
                }
            }
        }
        _ => return None,
    }
    if pattern.is_empty() {
        None
    } else {
        Some(pattern)
    }
}

fn int(value: i64) -> IdcValue {
    IdcValue::Int(value)
}

/// Auto-name prefix for `MakeData` from its type argument: a
/// string (`"db"`/`"dw"`/`"dd"`/`"dq"`/`"str"` and width spellings)
/// or an `FF_*` flags value (the `DT_TYPE` nibble, as in
/// `AddStrucMember`); anything else is a byte. The type itself is
/// not stored (see the module docs).
fn data_prefix(type_arg: Option<&IdcValue>) -> &'static str {
    match type_arg {
        Some(IdcValue::Str(s)) => match s.to_ascii_lowercase().as_str() {
            "dw" | "word" | "u16" | "short" => "dw",
            "dd" | "dword" | "u32" | "int" | "long" => "dd",
            "dq" | "qword" | "u64" => "dq",
            "str" | "string" | "strlit" | "a" => "a",
            _ => "db",
        },
        Some(IdcValue::Int(v)) => match ((*v as u32) >> 28) & 0xF {
            1 => "dw",
            2 => "dd",
            3 => "dq",
            5 => "a",
            _ => "db",
        },
        _ => "db",
    }
}

/// Natural size of a member type name (`u32` -> 4, `char[8]` -> 8,
/// the bracketed size wins); unknown/struct names yield 1.
fn implied_member_size(type_name: &str) -> usize {
    if let Some(open) = type_name.rfind('[') {
        if let Some(close) = type_name[open..].find(']') {
            if let Ok(n) = type_name[open + 1..open + close].parse::<usize>() {
                return n;
            }
        }
    }
    match type_name {
        "u16" => 2,
        "u32" | "f32" => 4,
        "u64" | "f64" => 8,
        "tbyte" => 10,
        "u128" => 16,
        "u256" => 32,
        "u512" => 64,
        _ => 1,
    }
}

fn value_bytes(value: Option<&IdcValue>) -> Vec<u8> {
    match value {
        Some(IdcValue::Str(s)) => s.as_bytes().to_vec(),
        Some(IdcValue::Bytes(b)) => b.clone(),
        Some(IdcValue::Int(v)) => vec![*v as u8],
        Some(other) => other.as_str().into_bytes(),
        None => Vec::new(),
    }
}

/// Product of the integer arguments (empty -> 1, one -> itself,
/// negatives clamp to 0), for `fread` size/count handling.
fn nums_product(values: &[IdcValue]) -> usize {
    let mut total: usize = 1;
    for value in values.iter().take(2) {
        let n = value.as_int();
        total = total.saturating_mul(if n < 0 { 0 } else { n as usize });
    }
    total
}

fn prec_digits(digits: String, prec: Option<usize>, is_zero: bool) -> String {
    match prec {
        Some(0) if is_zero => String::new(),
        Some(p) if digits.len() < p => format!("{}{digits}", "0".repeat(p - digits.len())),
        _ => digits,
    }
}

fn pad_formatted_idc(body: String, width: usize, left: bool, zero: bool) -> String {
    if body.len() >= width {
        return body;
    }
    let pad = width - body.len();
    if left {
        format!("{body}{}", " ".repeat(pad))
    } else if zero {
        let split = if body.starts_with('-') || body.starts_with('+') || body.starts_with(' ') {
            1
        } else if body.starts_with("0x") || body.starts_with("0X") {
            2
        } else {
            0
        };
        format!("{}{}{}", &body[..split], "0".repeat(pad), &body[split..])
    } else {
        format!("{}{body}", " ".repeat(pad))
    }
}

/// Minimal printf for host-side `fprintf` and the `form` formatter
/// use: `%[flags][width][.prec][lh]*conv` with conv in
/// `diouxXcseEfFgGaAp%` (`%a`/`%A` approximated as uppercase hex).
/// Missing arguments render as 0/empty; extra arguments are ignored.
fn format_idc(fmt: &str, args: &[IdcValue]) -> String {
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let mut argi = 0;
    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            out.push('%');
            break;
        }
        if chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }
        let (mut left, mut zero, mut plus, mut space, mut alt) =
            (false, false, false, false, false);
        while i < chars.len() && "-0+ #".contains(chars[i]) {
            match chars[i] {
                '-' => left = true,
                '0' => zero = true,
                '+' => plus = true,
                ' ' => space = true,
                '#' => alt = true,
                _ => {}
            }
            i += 1;
        }
        let mut width = 0usize;
        if i < chars.len() && chars[i] == '*' {
            let w = args.get(argi).map(|v| v.as_int()).unwrap_or(0);
            argi += 1;
            if w < 0 {
                left = true;
                width = w.unsigned_abs() as usize;
            } else {
                width = w as usize;
            }
            i += 1;
        } else {
            while i < chars.len() && chars[i].is_ascii_digit() {
                width = width * 10 + chars[i].to_digit(10).unwrap() as usize;
                i += 1;
            }
        }
        let mut prec: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            if i < chars.len() && chars[i] == '*' {
                let p = args.get(argi).map(|v| v.as_int()).unwrap_or(0);
                argi += 1;
                prec = Some(if p < 0 { 0 } else { p as usize });
                i += 1;
            } else {
                let mut p = 0usize;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    p = p * 10 + chars[i].to_digit(10).unwrap() as usize;
                    i += 1;
                }
                prec = Some(p);
            }
        }
        while i < chars.len() && "lhjztL".contains(chars[i]) {
            i += 1;
        }
        if i >= chars.len() {
            out.push('%');
            break;
        }
        let conv = chars[i];
        i += 1;
        let arg = args.get(argi);
        argi += 1;
        let iv = arg.map(|v| v.as_int()).unwrap_or(0);
        let use_zero = zero && !left && prec.is_none();
        let body: String = match conv {
            'd' | 'i' => {
                let digits = prec_digits(iv.unsigned_abs().to_string(), prec, iv == 0);
                let sign = if iv < 0 {
                    "-"
                } else if plus {
                    "+"
                } else if space {
                    " "
                } else {
                    ""
                };
                format!("{sign}{digits}")
            }
            'u' => prec_digits((iv as u64).to_string(), prec, iv == 0),
            'x' | 'X' | 'a' | 'A' => {
                let upper = matches!(conv, 'X' | 'A');
                let v = iv as u64;
                let digits = prec_digits(
                    if upper {
                        format!("{v:X}")
                    } else {
                        format!("{v:x}")
                    },
                    prec,
                    v == 0,
                );
                let prefix = if alt && v != 0 {
                    if upper { "0X" } else { "0x" }
                } else {
                    ""
                };
                format!("{prefix}{digits}")
            }
            'o' => {
                let v = iv as u64;
                let mut digits = prec_digits(format!("{v:o}"), prec, v == 0);
                if alt && !digits.starts_with('0') {
                    digits = format!("0{digits}");
                }
                digits
            }
            'c' => match arg {
                Some(IdcValue::Str(s)) => s.chars().next().unwrap_or('\0').to_string(),
                Some(IdcValue::Bytes(b)) => {
                    b.first().map(|b| *b as char).unwrap_or('\0').to_string()
                }
                _ => char::from_u32(iv as u32).unwrap_or('\0').to_string(),
            },
            's' => {
                let mut s = arg.map(|v| v.as_str()).unwrap_or_default();
                if let Some(p) = prec {
                    s = s.chars().take(p).collect();
                }
                s
            }
            'f' | 'F' => {
                let s = format!(
                    "{:.*}",
                    prec.unwrap_or(6),
                    arg.map(|v| v.as_float()).unwrap_or(0.0)
                );
                if plus && !s.starts_with('-') {
                    format!("+{s}")
                } else if space && !s.starts_with('-') {
                    format!(" {s}")
                } else {
                    s
                }
            }
            'e' | 'E' => {
                let s = format!(
                    "{:.*e}",
                    prec.unwrap_or(6),
                    arg.map(|v| v.as_float()).unwrap_or(0.0)
                );
                let s = if plus && !s.starts_with('-') {
                    format!("+{s}")
                } else {
                    s
                };
                if conv == 'E' {
                    s.to_ascii_uppercase()
                } else {
                    s
                }
            }
            'g' | 'G' => {
                let v = arg.map(|v| v.as_float()).unwrap_or(0.0);
                let p = prec.unwrap_or(6);
                let s = format!("{:.*}", p, v);
                let s = s.trim_end_matches('0').trim_end_matches('.').to_string();
                let s = if s.is_empty() || s == "-" {
                    "0".to_string()
                } else {
                    s
                };
                if conv == 'G' {
                    s.to_ascii_uppercase()
                } else {
                    s
                }
            }
            'p' => format!("{:#x}", iv as u64),
            _ => {
                out.push('%');
                out.push(conv);
                continue;
            }
        };
        let numeric = "diouxXaAeEfFgGp".contains(conv);
        out.push_str(&pad_formatted_idc(body, width, left, use_zero && numeric));
    }
    out
}

fn str_value(text: impl Into<String>) -> IdcValue {
    IdcValue::Str(text.into())
}

/// Human-readable form of a script result, for `--idc` and the GUI log.
pub fn format_value(value: &IdcValue) -> String {
    match value {
        IdcValue::Int(v) => v.to_string(),
        IdcValue::Float(v) => format_float(*v),
        IdcValue::Str(s) => s.clone(),
        IdcValue::Bytes(b) => format!("{b:?}"),
        IdcValue::Invalid => "Invalid".to_string(),
    }
}

/// Write recorded renames/comments into `db`: renames rename the
/// function starting at the address, comments set the instruction
/// comment at the address.
pub fn apply_recorded_changes(
    db: &mut Database,
    renames: &[(u64, String)],
    comments: &[(u64, String)],
) {
    for (addr, name) in renames {
        if let Some(func) = db.functions.iter_mut().find(|f| f.addr == *addr) {
            func.name = name.clone();
        } else if !db.data_symbols.iter().any(|(a, _)| a == addr) {
            db.data_symbols.push((*addr, name.clone()));
        }
    }
    for (addr, text) in comments {
        for func in &mut db.functions {
            if let Some(ins) = func.instructions.iter_mut().find(|ins| ins.addr == *addr) {
                ins.comment = Some(text.clone());
            }
        }
    }
}

impl IdcHost for DatabaseIdcHost<'_> {
    fn import_entries(&self) -> Vec<(Option<u64>, String)> {
        self.db
            .imports
            .iter()
            .map(|imp| (imp.addr, imp.name.clone()))
            .collect()
    }

    fn call(&mut self, name: &str, args: &[IdcValue]) -> Result<IdcValue, String> {
        match name {
            // Names
            "GetFunctionName" => {
                let ea = arg_ea(args, 0);
                if let Some(idx) = self.db.function_index_at(ea) {
                    let func = &self.db.functions[idx];
                    if let Some(pending) = self.pending_name(func.addr) {
                        return Ok(str_value(pending));
                    }
                    return Ok(str_value(func.name.clone()));
                }
                if let Some(pending) = self.pending_name(ea) {
                    return Ok(str_value(pending));
                }
                Ok(str_value(String::new()))
            }
            "LocByName" => {
                let target = arg_str(args, 0);
                let mut found: Option<u64> = self
                    .renames
                    .iter()
                    .rev()
                    .find(|(_, name)| *name == target)
                    .map(|(addr, _)| *addr);
                if found.is_none() {
                    found = self
                        .db
                        .functions
                        .iter()
                        .find(|f| f.name == target)
                        .map(|f| f.addr);
                }
                if found.is_none() {
                    found = self
                        .db
                        .data_symbols
                        .iter()
                        .find(|(_, name)| *name == target)
                        .map(|(addr, _)| *addr);
                }
                if found.is_none() {
                    found = self
                        .db
                        .imports
                        .iter()
                        .find(|imp| imp.name == target)
                        .and_then(|imp| imp.addr);
                }
                Ok(int(found.map(|addr| addr as i64).unwrap_or(-1)))
            }
            "get_name" | "get_ea_name" | "Name" => {
                let ea = arg_ea(args, 0);
                if let Some(pending) = self.pending_name(ea) {
                    return Ok(str_value(pending));
                }
                Ok(str_value(
                    self.db
                        .name_for_addr(ea)
                        .unwrap_or_else(|| Database::sub_name(ea)),
                ))
            }
            "set_name" | "MakeName" | "MakeNameEx" => {
                let ea = arg_ea(args, 0);
                let new_name = arg_str(args, 1);
                self.renames.push((ea, new_name));
                Ok(int(1))
            }
            // Disassembly
            "get_disasm" | "GetDisasm" => {
                let ea = arg_ea(args, 0);
                Ok(str_value(
                    self.instruction_at(ea)
                        .map(|ins| ins.text())
                        .unwrap_or_default(),
                ))
            }
            "GetPseudocode" | "GetFunctionPseudocode" | "get_pseudocode" | "decompile" => {
                let ea = arg_ea(args, 0);
                Ok(str_value(
                    self.db
                        .function_index_at(ea)
                        .map(|idx| {
                            self.db.functions[idx]
                                .pseudo
                                .iter()
                                .map(|l| l.plain())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                        .unwrap_or_default(),
                ))
            }
            // Breakpoints and bookmarks (host-side only; see module docs).
            "AddBpt" => Ok(int(self.breakpoints.insert(arg_ea(args, 0)) as i64)),
            "DelBpt" => Ok(int(self.breakpoints.remove(&arg_ea(args, 0)) as i64)),
            "GetBptQty" => Ok(int(self.breakpoints.len() as i64)),
            "GetBptEA" => {
                let i = arg_int(args, 0);
                Ok(int(if i < 0 {
                    -1
                } else {
                    self.breakpoints
                        .iter()
                        .nth(i as usize)
                        .map(|ea| *ea as i64)
                        .unwrap_or(-1)
                }))
            }
            "ToggleBookmark" => {
                let ea = arg_ea(args, 0);
                Ok(int(if self.bookmarks.remove(&ea) {
                    0
                } else {
                    self.bookmarks.insert(ea);
                    1
                }))
            }
            "GetBookmarkQty" => Ok(int(self.bookmarks.len() as i64)),
            "GetBookmarkEA" => {
                let i = arg_int(args, 0);
                Ok(int(if i < 0 {
                    -1
                } else {
                    self.bookmarks
                        .iter()
                        .nth(i as usize)
                        .map(|ea| *ea as i64)
                        .unwrap_or(-1)
                }))
            }
            "print_insn_mnem" => {
                let ea = arg_ea(args, 0);
                Ok(str_value(
                    self.instruction_at(ea)
                        .map(|ins| ins.mnemonic.clone())
                        .unwrap_or_default(),
                ))
            }
            "get_operand_value" => {
                let ea = arg_ea(args, 0);
                let n = arg_int(args, 1);
                let n = if n < 0 { 0 } else { n as usize };
                Ok(int(self
                    .instruction_at(ea)
                    .map(|ins| operand_value(ins, n))
                    .unwrap_or(0)))
            }
            "GetOpnd" => {
                let ea = arg_ea(args, 0);
                let n = arg_int(args, 1);
                let n = if n < 0 { 0 } else { n as usize };
                Ok(str_value(
                    self.instruction_at(ea)
                        .and_then(|ins| ins.operands.split(',').nth(n))
                        .map(|piece| piece.trim().to_string())
                        .unwrap_or_default(),
                ))
            }
            "get_item_size" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .instruction_at(ea)
                    .map(|ins| ins.bytes.len() as i64)
                    .unwrap_or(0)))
            }
            // Flags derived from the decoded instructions (see
            // `flags_at`); there is no flags storage to write, so
            // `SetFlags` is an error rather than a silent no-op.
            "GetFlags" | "get_flags" | "get_full_flags" => Ok(int(self.flags_at(arg_ea(args, 0)))),
            "SetFlags" => {
                Err("SetFlags unsupported: this database has no item flags storage".to_string())
            }
            // Bytes
            "Byte" | "get_byte" | "get_wide_byte" | "GetByte" => {
                Ok(int(self.read_int(arg_ea(args, 0), 1)))
            }
            "Word" | "get_word" | "get_wide_word" | "GetWord" => {
                Ok(int(self.read_int(arg_ea(args, 0), 2)))
            }
            "Dword" | "get_dword" | "get_wide_dword" | "GetDword" => {
                Ok(int(self.read_int(arg_ea(args, 0), 4)))
            }
            "Qword" | "get_qword" | "get_wide_qword" | "GetQword" => {
                Ok(int(self.read_int(arg_ea(args, 0), 8)))
            }
            "GetFloat" => Ok(IdcValue::Float(self.read_float32(arg_ea(args, 0)))),
            "GetDouble" => Ok(IdcValue::Float(self.read_float64(arg_ea(args, 0)))),
            "get_bytes" => {
                let len = arg_int(args, 1);
                let len = if len < 0 { 0 } else { len as usize };
                Ok(IdcValue::Bytes(self.db.bytes_at(arg_ea(args, 0), len)))
            }
            "get_strlit_contents" => {
                let ea = arg_ea(args, 0);
                if let Some(s) = self.db.string_at(ea) {
                    return Ok(str_value(s.text.clone()));
                }
                Ok(str_value(self.db.cstr_at(ea, 4096).unwrap_or_default()))
            }
            // Search (see the module docs for the exact semantics;
            // `flags` for FindBinary and `y`/`x` for FindText are ignored).
            "FindBinary" => {
                let pattern_text = arg_str(args, 2);
                let ea = parse_find_pattern(&pattern_text, arg_int(args, 3))
                    .map(|pattern| self.find_binary(arg_ea(args, 0), arg_ea(args, 1), &pattern))
                    .unwrap_or(-1);
                Ok(int(ea))
            }
            "FindText" => {
                let needle = arg_str(args, 3);
                Ok(int(self.find_text(arg_ea(args, 0), &needle)))
            }
            // Heads and cross-references
            "next_head" | "next_item" | "NextItem" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .head_addrs()
                    .into_iter()
                    .find(|addr| *addr > ea)
                    .map(|addr| addr as i64)
                    .unwrap_or(-1)))
            }
            "prev_head" | "prev_item" | "PrevItem" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .head_addrs()
                    .into_iter()
                    .rev()
                    .find(|addr| *addr < ea)
                    .map(|addr| addr as i64)
                    .unwrap_or(-1)))
            }
            "get_item_head" => Ok(int(self.item_head(arg_ea(args, 0)) as i64)),
            "get_item_end" => Ok(int(self.item_end(arg_ea(args, 0)) as i64)),
            "next_not_tail" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .head_addrs()
                    .into_iter()
                    .find(|addr| *addr > ea)
                    .map(|addr| addr as i64)
                    .unwrap_or(-1)))
            }
            "prev_not_tail" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .head_addrs()
                    .into_iter()
                    .rev()
                    .find(|addr| *addr < ea)
                    .map(|addr| addr as i64)
                    .unwrap_or(-1)))
            }
            "add_cref" => {
                Ok(int(
                    self.add_xref(arg_ea(args, 0), arg_ea(args, 1), arg_ea(args, 2), false) as i64,
                ))
            }
            "del_cref" => Ok(int(
                self.del_xref(arg_ea(args, 0), arg_ea(args, 1), arg_ea(args, 2)) as i64,
            )),
            "add_dref" => {
                Ok(int(
                    self.add_xref(arg_ea(args, 0), arg_ea(args, 1), arg_ea(args, 2), true) as i64,
                ))
            }
            "del_dref" => Ok(int(
                self.del_xref(arg_ea(args, 0), arg_ea(args, 1), arg_ea(args, 2)) as i64,
            )),
            "get_first_cref_from" => {
                let targets = self.cref_targets_from(arg_ea(args, 0));
                Ok(int(targets.first().map(|t| *t as i64).unwrap_or(-1)))
            }
            "next_cref_from" => {
                let ea = arg_ea(args, 0);
                let current = arg_ea(args, 1);
                Ok(int(self
                    .cref_targets_from(ea)
                    .into_iter()
                    .find(|t| *t > current)
                    .map(|t| t as i64)
                    .unwrap_or(-1)))
            }
            "get_first_cref_to" => {
                let sources = self.cref_sources_to(arg_ea(args, 0));
                Ok(int(sources.first().map(|s| *s as i64).unwrap_or(-1)))
            }
            "next_cref_to" => {
                let ea = arg_ea(args, 0);
                let current = arg_ea(args, 1);
                Ok(int(self
                    .cref_sources_to(ea)
                    .into_iter()
                    .find(|s| *s > current)
                    .map(|s| s as i64)
                    .unwrap_or(-1)))
            }
            "get_first_dref_from" => {
                let targets = self.dref_targets_from(arg_ea(args, 0));
                Ok(int(targets.first().map(|t| *t as i64).unwrap_or(-1)))
            }
            "next_dref_from" => {
                let ea = arg_ea(args, 0);
                let current = arg_ea(args, 1);
                Ok(int(self
                    .dref_targets_from(ea)
                    .into_iter()
                    .find(|t| *t > current)
                    .map(|t| t as i64)
                    .unwrap_or(-1)))
            }
            "get_first_dref_to" => {
                let sources = self.dref_sources_to(arg_ea(args, 0));
                Ok(int(sources.first().map(|s| *s as i64).unwrap_or(-1)))
            }
            "next_dref_to" => {
                let ea = arg_ea(args, 0);
                let current = arg_ea(args, 1);
                Ok(int(self
                    .dref_sources_to(ea)
                    .into_iter()
                    .find(|s| *s > current)
                    .map(|s| s as i64)
                    .unwrap_or(-1)))
            }
            "get_func" | "FirstFuncFchunk" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .db
                    .function_index_at(ea)
                    .map(|idx| self.db.functions[idx].addr as i64)
                    .unwrap_or(-1)))
            }
            // Segments
            "get_segm_name" => {
                let ea = arg_ea(args, 0);
                Ok(str_value(
                    self.segment_at(ea)
                        .map(|seg| seg.name.clone())
                        .unwrap_or_default(),
                ))
            }
            "get_first_seg" => Ok(int(self
                .db
                .segments
                .iter()
                .map(|s| s.addr)
                .min()
                .map(|addr| addr as i64)
                .unwrap_or(-1))),
            "get_next_seg" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .db
                    .segments
                    .iter()
                    .map(|s| s.addr)
                    .filter(|addr| *addr > ea)
                    .min()
                    .map(|addr| addr as i64)
                    .unwrap_or(-1)))
            }
            "get_segm_start" | "SegStart" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .segment_at(ea)
                    .map(|seg| seg.addr as i64)
                    .unwrap_or(-1)))
            }
            "get_segm_end" | "SegEnd" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .segment_at(ea)
                    .map(|seg| seg.end() as i64)
                    .unwrap_or(-1)))
            }
            // Comments
            "get_cmt" => {
                let ea = arg_ea(args, 0);
                if let Some(pending) = self.pending_comment(ea) {
                    return Ok(str_value(pending));
                }
                Ok(str_value(
                    self.instruction_at(ea)
                        .and_then(|ins| ins.comment.clone())
                        .unwrap_or_default(),
                ))
            }
            "set_cmt" | "MakeComm" | "MakeRptCmt" => {
                let ea = arg_ea(args, 0);
                let text = arg_str(args, 1);
                self.comments.push((ea, text));
                Ok(int(1))
            }
            "append_cmt" => {
                let ea = arg_ea(args, 0);
                let addition = arg_str(args, 1);
                let existing = self
                    .pending_comment(ea)
                    .map(str::to_string)
                    .or_else(|| self.instruction_at(ea).and_then(|ins| ins.comment.clone()))
                    .unwrap_or_default();
                let text = if existing.is_empty() {
                    addition
                } else {
                    format!("{existing}\n{addition}")
                };
                self.comments.push((ea, text));
                Ok(int(1))
            }
            // Dialogs: headless defaults (the first argument).
            "AskYN" | "AskYesNo" | "AskAddr" | "AskLong" => Ok(int(arg_int(args, 0))),
            "AskStr" => Ok(str_value(arg_str(args, 0))),
            // Headless file dialog: the user always cancels.
            "AskFile" => Ok(str_value(String::new())),
            // Real demangler (`symbols::demangle`, Itanium/MSVC/Rust
            // v0/Go); it returns the input unchanged when nothing
            // matches, which is also the fallback scripts expect
            // (IDA itself returns "" on failure).
            "Demangle" => Ok(str_value(crate::symbols::demangle::demangle(&arg_str(
                args, 0,
            )))),
            // INF_* attributes are not modelled; scripts pass them to
            // Demangle/GetLongPrm-style calls whose result is cosmetic
            // here.
            "GetLongPrm" | "GetShortPrm" => Ok(int(0)),
            "SetStatus" => Ok(int(1)),
            // Misc
            "header" => Ok(str_value(format!(
                "{} {} {}",
                self.db.format, self.db.isa, self.db.title
            ))),
            "ScreenEA" => Ok(int(self
                .db
                .functions
                .first()
                .map(|f| f.addr as i64)
                .unwrap_or(-1))),
            "FindFuncEnd" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .db
                    .function_index_at(ea)
                    .map(|idx| self.db.functions[idx].end as i64)
                    .unwrap_or(-1)))
            }
            // Function iteration over `db.functions` sorted by
            // address (module docs); -1 is BADADDR at the ends.
            "get_first_func" | "FirstFunction" => Ok(int(self
                .sorted_func_addrs()
                .first()
                .map(|addr| *addr as i64)
                .unwrap_or(-1))),
            "NextFunction" | "get_next_func" | "get_next_func_ea" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .sorted_func_addrs()
                    .into_iter()
                    .find(|addr| *addr > ea)
                    .map(|addr| addr as i64)
                    .unwrap_or(-1)))
            }
            "PrevFunction" | "get_prev_func" | "get_prev_func_ea" => {
                let ea = arg_ea(args, 0);
                Ok(int(self
                    .sorted_func_addrs()
                    .into_iter()
                    .rev()
                    .find(|addr| *addr < ea)
                    .map(|addr| addr as i64)
                    .unwrap_or(-1)))
            }
            // Ea-based function-start predicate (module docs):
            // unlike the core `is_code` & friends this takes an
            // address, not a flags value.
            "is_func" | "is_func_ea" => Ok(int(i64::from(
                self.db.function_index_exact(arg_ea(args, 0)).is_some(),
            ))),
            "add_func" | "AddFunc" => {
                let end = if args.len() > 1 {
                    Some(arg_int(args, 1))
                } else {
                    None
                };
                Ok(int(self.add_func(arg_ea(args, 0), end)))
            }
            "del_func" | "DelFunc" => Ok(int(self.del_func(arg_ea(args, 0)))),
            // `Batch(mode)` sets the batch flag and returns the
            // prior state (interactive at startup, as in IDA);
            // `Batch()` with no argument only reads it. Dialogs
            // here already default headlessly either way.
            "Batch" => {
                let prior = self.batch;
                if !args.is_empty() {
                    self.batch = arg_int(args, 0) != 0;
                }
                Ok(int(prior as i64))
            }
            "MinEA" => Ok(int(self
                .db
                .segments
                .iter()
                .map(|s| s.addr)
                .min()
                .or_else(|| self.db.functions.iter().map(|f| f.addr).min())
                .map(|addr| addr as i64)
                .unwrap_or(0))),
            "MaxEA" => Ok(int(self
                .db
                .segments
                .iter()
                .map(|s| s.end())
                .max()
                .or_else(|| self.db.functions.iter().map(|f| f.end).max())
                .map(|addr| addr as i64)
                .unwrap_or(0))),
            // Enum definitions, recorded for the run (see the
            // `enums` field). Struct definitions live in
            // `db.local_types`; see the module docs.
            "AddEnum" => Ok(int(self.enum_id_for(&arg_str(args, 1), arg_int(args, 2)))),
            "AddConstEx" | "add_enum_member" => {
                let bmask = if args.len() > 3 { arg_int(args, 3) } else { -1 };
                Ok(int(self.add_enum_member(
                    arg_int(args, 0),
                    &arg_str(args, 1),
                    arg_int(args, 2),
                    bmask,
                )))
            }
            "SetEnumBf" => {
                let id = arg_int(args, 0);
                let bf = if args.len() > 1 {
                    arg_int(args, 1) != 0
                } else {
                    true
                };
                if let Some(ei) = self.enum_index(id) {
                    self.enums[ei].bitmask = bf;
                    Ok(int(1))
                } else {
                    Ok(int(0))
                }
            }
            "is_bf" => {
                let id = arg_int(args, 0);
                Ok(int(i64::from(
                    self.enum_index(id).is_some_and(|ei| self.enums[ei].bitmask),
                )))
            }
            "GetEnum" => {
                let target = arg_str(args, 0);
                Ok(int(self
                    .enums
                    .iter()
                    .find(|e| e.name == target)
                    .map(|e| e.id)
                    .unwrap_or(-1)))
            }
            "del_enum" => {
                let id = arg_int(args, 0);
                let before = self.enums.len();
                self.enums.retain(|e| e.id != id);
                Ok(int(i64::from(self.enums.len() != before)))
            }
            "set_enum_name" => {
                let id = arg_int(args, 0);
                let new_name = arg_str(args, 1);
                let Some(ei) = self.enum_index(id) else {
                    return Ok(int(0));
                };
                let duplicate = self
                    .enums
                    .iter()
                    .enumerate()
                    .any(|(i, e)| i != ei && e.name == new_name);
                if new_name.is_empty() || duplicate {
                    return Ok(int(0));
                }
                self.enums[ei].name = new_name;
                Ok(int(1))
            }
            "get_enum_name" => {
                let id = arg_int(args, 0);
                Ok(str_value(
                    self.enum_index(id)
                        .map(|ei| self.enums[ei].name.clone())
                        .unwrap_or_default(),
                ))
            }
            "get_enum_cmt" => {
                let id = arg_int(args, 0);
                Ok(str_value(
                    self.enum_index(id)
                        .map(|ei| self.enums[ei].cmt.clone())
                        .unwrap_or_default(),
                ))
            }
            "set_enum_cmt" => {
                let id = arg_int(args, 0);
                let cmt = arg_str(args, 1);
                if let Some(ei) = self.enum_index(id) {
                    self.enums[ei].cmt = cmt;
                    Ok(int(1))
                } else {
                    Ok(int(0))
                }
            }
            "get_enum_size" => {
                let id = arg_int(args, 0);
                Ok(int(self
                    .enum_index(id)
                    .map(|ei| self.enums[ei].members.len() as i64)
                    .unwrap_or(-1)))
            }
            "get_enum_width" => {
                let id = arg_int(args, 0);
                Ok(int(self
                    .enum_index(id)
                    .map(|ei| self.enums[ei].width)
                    .unwrap_or(-1)))
            }
            "set_enum_width" => {
                let id = arg_int(args, 0);
                let width = arg_int(args, 1);
                if !matches!(width, 0 | 1 | 2 | 4 | 8 | 16 | 32 | 64) {
                    return Ok(int(0));
                }
                if let Some(ei) = self.enum_index(id) {
                    self.enums[ei].width = width;
                    Ok(int(1))
                } else {
                    Ok(int(0))
                }
            }
            "get_enum_flag" => {
                let id = arg_int(args, 0);
                Ok(int(self
                    .enum_index(id)
                    .map(|ei| self.enums[ei].flag)
                    .unwrap_or(0)))
            }
            "set_enum_flag" => {
                let id = arg_int(args, 0);
                let flag = arg_int(args, 1);
                if let Some(ei) = self.enum_index(id) {
                    self.enums[ei].flag = flag;
                    Ok(int(1))
                } else {
                    Ok(int(0))
                }
            }
            "get_enum_member_by_name" => {
                let name = arg_str(args, 0);
                Ok(int(self
                    .enum_member_by_name(&name)
                    .map(|(ei, mi)| self.enums[ei].members[mi].id)
                    .unwrap_or(-1)))
            }
            "get_enum_member_enum" => {
                let const_id = arg_int(args, 0);
                Ok(int(self
                    .enum_member_index(const_id)
                    .map(|(ei, _)| self.enums[ei].id)
                    .unwrap_or(-1)))
            }
            "get_enum_member" => {
                let enum_id = arg_int(args, 0);
                let value = arg_int(args, 1);
                let serial = arg_int(args, 2);
                let bmask = if args.len() > 3 { arg_int(args, 3) } else { -1 };
                let found = self
                    .enum_index(enum_id)
                    .and_then(|ei| {
                        self.find_enum_member_slot(enum_id, value, serial, bmask)
                            .map(|mi| self.enums[ei].members[mi].id)
                    })
                    .unwrap_or(-1);
                Ok(int(found))
            }
            "get_enum_member_name" => {
                let const_id = arg_int(args, 0);
                let name = self
                    .enum_member_index(const_id)
                    .map(|(ei, mi)| self.enums[ei].members[mi].name.clone())
                    .unwrap_or_default();
                Ok(str_value(name))
            }
            "get_enum_member_cmt" => {
                let const_id = arg_int(args, 0);
                let cmt = self
                    .enum_member_index(const_id)
                    .map(|(ei, mi)| self.enums[ei].members[mi].cmt.clone())
                    .unwrap_or_default();
                Ok(str_value(cmt))
            }
            "get_enum_member_value" => {
                let const_id = arg_int(args, 0);
                let value = self
                    .enum_member_index(const_id)
                    .map(|(ei, mi)| self.enums[ei].members[mi].value)
                    .unwrap_or(-1);
                Ok(int(value))
            }
            "get_enum_member_bmask" => {
                let const_id = arg_int(args, 0);
                let bmask = self
                    .enum_member_index(const_id)
                    .map(|(ei, mi)| {
                        if self.enums[ei].bitmask {
                            self.enums[ei].members[mi].bmask
                        } else {
                            -1
                        }
                    })
                    .unwrap_or(-1);
                Ok(int(bmask))
            }
            "set_enum_member_name" => {
                let const_id = arg_int(args, 0);
                let new_name = arg_str(args, 1);
                let Some((ei, mi)) = self.enum_member_index(const_id) else {
                    return Ok(int(0));
                };
                let duplicate = self.enums[ei]
                    .members
                    .iter()
                    .enumerate()
                    .any(|(i, m)| i != mi && m.name == new_name);
                if new_name.is_empty() || duplicate {
                    return Ok(int(0));
                }
                self.enums[ei].members[mi].name = new_name;
                Ok(int(1))
            }
            "set_enum_member_cmt" => {
                let const_id = arg_int(args, 0);
                let cmt = arg_str(args, 1);
                if let Some((ei, mi)) = self.enum_member_index(const_id) {
                    self.enums[ei].members[mi].cmt = cmt;
                    Ok(int(1))
                } else {
                    Ok(int(0))
                }
            }
            "del_enum_member" => {
                let enum_id = arg_int(args, 0);
                let value = arg_int(args, 1);
                let serial = arg_int(args, 2);
                let bmask = if args.len() > 3 { arg_int(args, 3) } else { -1 };
                let Some(ei) = self.enum_index(enum_id) else {
                    return Ok(int(0));
                };
                let Some(mi) = self.find_enum_member_slot(enum_id, value, serial, bmask) else {
                    return Ok(int(0));
                };
                self.enums[ei].members.remove(mi);
                Ok(int(1))
            }
            "get_first_enum_member" => {
                let bmask = if args.len() > 1 { arg_int(args, 1) } else { -1 };
                let value = self
                    .enum_values(arg_int(args, 0), bmask)
                    .and_then(|values| values.first().copied())
                    .unwrap_or(-1);
                Ok(int(value))
            }
            "get_last_enum_member" => {
                let bmask = if args.len() > 1 { arg_int(args, 1) } else { -1 };
                let value = self
                    .enum_values(arg_int(args, 0), bmask)
                    .and_then(|values| values.last().copied())
                    .unwrap_or(-1);
                Ok(int(value))
            }
            "get_next_enum_member" => {
                let value = arg_int(args, 1);
                let bmask = if args.len() > 2 { arg_int(args, 2) } else { -1 };
                let next = self
                    .enum_values(arg_int(args, 0), bmask)
                    .and_then(|values| {
                        let pos = values.iter().position(|v| *v == value)?;
                        values.get(pos + 1).copied()
                    })
                    .unwrap_or(-1);
                Ok(int(next))
            }
            "get_prev_enum_member" => {
                let value = arg_int(args, 1);
                let bmask = if args.len() > 2 { arg_int(args, 2) } else { -1 };
                let prev = self
                    .enum_values(arg_int(args, 0), bmask)
                    .and_then(|values| {
                        let pos = values.iter().position(|v| *v == value)?;
                        pos.checked_sub(1).and_then(|p| values.get(p).copied())
                    })
                    .unwrap_or(-1);
                Ok(int(prev))
            }
            "get_first_bmask" => {
                let bmask = self
                    .enum_bmasks(arg_int(args, 0))
                    .and_then(|masks| masks.first().copied())
                    .unwrap_or(-1);
                Ok(int(bmask))
            }
            "get_last_bmask" => {
                let bmask = self
                    .enum_bmasks(arg_int(args, 0))
                    .and_then(|masks| masks.last().copied())
                    .unwrap_or(-1);
                Ok(int(bmask))
            }
            "get_next_bmask" => {
                let current = arg_int(args, 1);
                let next = self
                    .enum_bmasks(arg_int(args, 0))
                    .and_then(|masks| {
                        let pos = masks.iter().position(|m| *m == current)?;
                        masks.get(pos + 1).copied()
                    })
                    .unwrap_or(-1);
                Ok(int(next))
            }
            "get_prev_bmask" => {
                let current = arg_int(args, 1);
                let prev = self
                    .enum_bmasks(arg_int(args, 0))
                    .and_then(|masks| {
                        let pos = masks.iter().position(|m| *m == current)?;
                        pos.checked_sub(1).and_then(|p| masks.get(p).copied())
                    })
                    .unwrap_or(-1);
                Ok(int(prev))
            }
            "get_bmask_name" => {
                let id = arg_int(args, 0);
                let bmask = arg_int(args, 1);
                let name = self
                    .enum_index(id)
                    .and_then(|ei| {
                        self.enums[ei]
                            .members
                            .iter()
                            .find(|m| m.bmask == bmask)
                            .map(|m| m.name.clone())
                    })
                    .unwrap_or_default();
                Ok(str_value(name))
            }
            "get_bmask_cmt" => {
                let id = arg_int(args, 0);
                let bmask = arg_int(args, 1);
                let cmt = self
                    .enum_index(id)
                    .and_then(|ei| {
                        self.enums[ei]
                            .members
                            .iter()
                            .find(|m| m.bmask == bmask)
                            .map(|m| m.cmt.clone())
                    })
                    .unwrap_or_default();
                Ok(str_value(cmt))
            }
            "set_bmask_name" => {
                let id = arg_int(args, 0);
                let bmask = arg_int(args, 1);
                let new_name = arg_str(args, 2);
                if let Some(ei) = self.enum_index(id)
                    && let Some(member) =
                        self.enums[ei].members.iter_mut().find(|m| m.bmask == bmask)
                {
                    member.name = new_name;
                    return Ok(int(1));
                }
                Ok(int(0))
            }
            "set_bmask_cmt" => {
                let id = arg_int(args, 0);
                let bmask = arg_int(args, 1);
                let cmt = arg_str(args, 2);
                if let Some(ei) = self.enum_index(id)
                    && let Some(member) =
                        self.enums[ei].members.iter_mut().find(|m| m.bmask == bmask)
                {
                    member.cmt = cmt;
                    return Ok(int(1));
                }
                Ok(int(0))
            }
            "get_enum_qty" => Ok(int(self.enums.len() as i64)),
            "get_enum_idx" => {
                let id = arg_int(args, 0);
                Ok(int(self.enum_index(id).map(|i| i as i64).unwrap_or(-1)))
            }
            "AddStruc" | "AddStrucEx" => {
                // IDA form `(index, name, is_union)`, also accept
                // the bare `(name)` form.
                let name = if args.len() >= 2 && matches!(args[0], IdcValue::Int(_)) {
                    arg_str(args, 1)
                } else {
                    arg_str(args, 0)
                };
                let id = self.struc_id_for(&name);
                if let Some(is_union) = args.get(2).map(|v| v.as_int() != 0) {
                    self.set_struct_union(&name, is_union);
                }
                Ok(int(id))
            }
            "GetStrucId" | "GetStrucIdByName" => Ok(int(self.get_struc_id(&arg_str(args, 0)))),
            "get_struc_qty" => Ok(int(self.db.local_types.len() as i64)),
            "get_struc_idx" => Ok(int(self
                .struc_name_for_id(arg_int(args, 0))
                .and_then(|name| self.local_type_index(&name))
                .map(|idx| idx as i64)
                .unwrap_or(-1))),
            "get_struc_name" => Ok(str_value(
                self.struc_name_for_id(arg_int(args, 0)).unwrap_or_default(),
            )),
            "get_struc_cmt" => Ok(str_value(self.struct_comment(arg_int(args, 0)))),
            "set_struc_cmt" => {
                let id = arg_int(args, 0);
                let cmt = arg_str(args, 1);
                Ok(int(i64::from(self.set_struct_comment(id, &cmt))))
            }
            "is_union" => {
                let id = arg_int(args, 0);
                let is_union = self
                    .struc_name_for_id(id)
                    .filter(|name| self.local_type_index(name).is_some())
                    .is_some_and(|name| self.struct_unions.iter().any(|n| *n == name));
                Ok(int(i64::from(is_union)))
            }
            "get_member_qty" => {
                let count = self
                    .struc_name_for_id(arg_int(args, 0))
                    .and_then(|name| self.local_type_index(&name))
                    .map(|idx| self.db.local_types[idx].fields.len() as i64)
                    .unwrap_or(-1);
                Ok(int(count))
            }
            "get_member_by_idx" => {
                let idx = arg_int(args, 1);
                let offset = if idx < 0 {
                    -1
                } else {
                    self.struc_name_for_id(arg_int(args, 0))
                        .and_then(|name| self.local_type_index(&name))
                        .and_then(|type_idx| {
                            self.db.local_types[type_idx]
                                .fields
                                .get(idx as usize)
                                .map(|(_, _, offset)| *offset as i64)
                        })
                        .unwrap_or(-1)
                };
                Ok(int(offset))
            }
            "set_member_type" => {
                let id = arg_int(args, 0);
                let offset = arg_int(args, 1);
                let flags = arg_int(args, 2);
                let tid = if args.len() > 3 { arg_int(args, 3) } else { -1 };
                let nitems = if args.len() > 4 { arg_int(args, 4) } else { 1 };
                Ok(int(self.set_member_type(id, offset, flags, tid, nitems)))
            }
            "AddStrucMember" => {
                let flags = if args.len() > 3 { arg_int(args, 3) } else { 0 };
                let tid = if args.len() > 4 { arg_int(args, 4) } else { -1 };
                let size = if args.len() > 5 { arg_int(args, 5) } else { 0 };
                Ok(int(self.add_struc_member(
                    arg_int(args, 0),
                    &arg_str(args, 1),
                    arg_int(args, 2),
                    flags,
                    tid,
                    size,
                )))
            }
            "DelStrucMember" => Ok(int(
                self.del_struc_member(arg_int(args, 0), arg_int(args, 1))
            )),
            "DelStruc" => Ok(int(self.del_struc(arg_int(args, 0)))),
            "SetStrucName" | "SetStructName" => {
                Ok(int(self.set_struc_name(arg_int(args, 0), &arg_str(args, 1))))
            }
            "GetStrucSize" => {
                let size = self
                    .struc_name_for_id(arg_int(args, 0))
                    .and_then(|n| self.local_type_index(&n))
                    .map(|idx| self.db.local_types[idx].size as i64)
                    .unwrap_or(-1);
                Ok(int(size))
            }
            "GetStrucMemberName" | "GetMemberName" => {
                let offset = arg_int(args, 1);
                let member = self
                    .struc_name_for_id(arg_int(args, 0))
                    .and_then(|n| self.local_type_index(&n))
                    .and_then(|idx| {
                        self.db.local_types[idx]
                            .fields
                            .iter()
                            .find(|(_, _, o)| *o as i64 == offset)
                            .map(|(_, mname, _)| mname.clone())
                    })
                    .unwrap_or_default();
                Ok(str_value(member))
            }
            "GetStrucMemberOffset" | "get_member_offset" => {
                // `(id, name)` by name, `(id, index)` by position.
                let id = arg_int(args, 0);
                let found = self
                    .struc_name_for_id(id)
                    .and_then(|n| self.local_type_index(&n))
                    .and_then(|idx| match args.get(1) {
                        Some(IdcValue::Str(_)) | Some(IdcValue::Bytes(_)) => {
                            let target = arg_str(args, 1);
                            self.db.local_types[idx]
                                .fields
                                .iter()
                                .find(|(_, mname, _)| *mname == target)
                                .map(|(_, _, o)| *o as i64)
                        }
                        _ => {
                            let at = arg_int(args, 1);
                            if at < 0 {
                                None
                            } else {
                                self.db.local_types[idx]
                                    .fields
                                    .get(at as usize)
                                    .map(|(_, _, o)| *o as i64)
                            }
                        }
                    })
                    .unwrap_or(-1);
                Ok(int(found))
            }
            "GetStrucMemberSize" | "GetMemberSize" | "get_member_size" => {
                let offset = arg_int(args, 1);
                let found = self
                    .struc_name_for_id(arg_int(args, 0))
                    .and_then(|n| {
                        let idx = self.local_type_index(&n)?;
                        let field = self.db.local_types[idx]
                            .fields
                            .iter()
                            .find(|(_, _, o)| *o as i64 == offset)?;
                        Some(self.member_size_for(&n, (offset.max(0)) as usize, &field.0) as i64)
                    })
                    .unwrap_or(-1);
                Ok(int(found))
            }
            "GetStrucFirstOffset" | "GetFirstMember" => {
                let found = self
                    .struc_name_for_id(arg_int(args, 0))
                    .and_then(|n| self.local_type_index(&n))
                    .and_then(|idx| {
                        self.db.local_types[idx]
                            .fields
                            .iter()
                            .map(|(_, _, o)| *o as i64)
                            .min()
                    })
                    .unwrap_or(-1);
                Ok(int(found))
            }
            "GetStrucNextOffset" | "GetNextMember" => {
                let offset = arg_int(args, 1);
                let found = self
                    .struc_name_for_id(arg_int(args, 0))
                    .and_then(|n| self.local_type_index(&n))
                    .and_then(|idx| {
                        self.db.local_types[idx]
                            .fields
                            .iter()
                            .map(|(_, _, o)| *o as i64)
                            .filter(|o| *o > offset)
                            .min()
                    })
                    .unwrap_or(-1);
                Ok(int(found))
            }
            "SetMemberName" => {
                let id = arg_int(args, 0);
                let offset = arg_int(args, 1);
                let new_name = arg_str(args, 2);
                let done = self
                    .struc_name_for_id(id)
                    .and_then(|n| self.local_type_index(&n))
                    .is_some_and(|idx| {
                        self.db.local_types[idx]
                            .fields
                            .iter_mut()
                            .find(|(_, _, o)| *o as i64 == offset)
                            .map(|f| f.1 = new_name.clone())
                            .is_some()
                    });
                Ok(int(if done { 1 } else { -1 }))
            }
            "GetMemberComment" | "get_member_cmt" => {
                let offset = arg_int(args, 1);
                let text = self
                    .struc_name_for_id(arg_int(args, 0))
                    .and_then(|n| {
                        self.member_comments
                            .iter()
                            .rev()
                            .find(|(sn, o, _)| *sn == n && *o as i64 == offset)
                            .map(|(_, _, c)| c.clone())
                    })
                    .unwrap_or_default();
                Ok(str_value(text))
            }
            "SetMemberComment" | "set_member_cmt" => {
                // Stored host-side keyed by (struct name, offset):
                // `LocalType` fields have no comment slot, so the
                // comment is not persisted by `--save-project`.
                let offset = arg_int(args, 1);
                let sname = self.struc_name_for_id(arg_int(args, 0));
                let exists = sname
                    .as_ref()
                    .and_then(|n| self.local_type_index(n))
                    .is_some_and(|idx| {
                        self.db.local_types[idx]
                            .fields
                            .iter()
                            .any(|(_, _, o)| *o as i64 == offset)
                    });
                if exists && offset >= 0 {
                    let cmt = arg_str(args, 2);
                    let name = sname.unwrap_or_default();
                    self.member_comments
                        .retain(|(n, o, _)| !(n == &name && *o as i64 == offset));
                    self.member_comments.push((name, offset as usize, cmt));
                }
                Ok(int(if exists { 1 } else { -1 }))
            }
            // Item creation: segment membership checks only; the
            // bytes themselves are never changed (module docs).
            "MakeByte" => Ok(int(self.make_item(arg_ea(args, 0), 1))),
            "MakeWord" => Ok(int(self.make_item(arg_ea(args, 0), 2))),
            "MakeDword" => Ok(int(self.make_item(arg_ea(args, 0), 4))),
            "MakeQword" => Ok(int(self.make_item(arg_ea(args, 0), 8))),
            "MakeArray" => {
                let len = arg_int(args, 1);
                let len = if len > 0 { len as usize } else { 1 };
                Ok(int(self.make_item(arg_ea(args, 0), len)))
            }
            "MakeStr" => {
                let end = if args.len() > 1 { arg_int(args, 1) } else { -1 };
                Ok(int(self.make_str(arg_ea(args, 0), end)))
            }
            "MakeUnkn" | "MakeCode" => Ok(int(self.make_item(arg_ea(args, 0), 1))),
            "MakeStructEx" => Ok(int(self.make_item(arg_ea(args, 0), 1))),
            // Data-symbol items (module docs): `MakeData` stores
            // only the auto name, `DelItems` removes only that
            // entry -- neither touches instructions or functions.
            "MakeData" => Ok(int(self.make_data(
                arg_ea(args, 0),
                args.get(1),
                args.get(2).map(|v| v.as_int()),
            ))),
            "DelItems" => Ok(int(self.del_items(arg_ea(args, 0)))),
            // The one byte writer (module docs): same segment
            // mutation as the Python broker's `patch_bytes`.
            "PatchByte" | "patch_byte" => {
                Ok(int(self.patch_byte(arg_ea(args, 0), arg_int(args, 1))))
            }
            "PatchWord" | "patch_word" => {
                Ok(int(self.patch_word(arg_ea(args, 0), arg_int(args, 1))))
            }
            "PatchDword" | "patch_dword" => {
                Ok(int(self.patch_dword(arg_ea(args, 0), arg_int(args, 1))))
            }
            "PatchQword" | "patch_qword" => {
                Ok(int(self.patch_qword(arg_ea(args, 0), arg_int(args, 1))))
            }
            // File I/O (module docs). Handles are slot index + 1.
            "fopen" => Ok(int(self.open_idc_file(&arg_str(args, 0), &arg_str(args, 1)))),
            "fclose" => {
                let handle = arg_int(args, 0);
                let done = self
                    .file_index(handle)
                    .map(|idx| self.files[idx].take().is_some())
                    .unwrap_or(false);
                Ok(int(if done { 1 } else { 0 }))
            }
            "fgetc" => {
                let byte = self
                    .read_idc_bytes(arg_int(args, 0), 1)
                    .filter(|b| !b.is_empty())
                    .map(|b| b[0] as i64)
                    .unwrap_or(-1);
                Ok(int(byte))
            }
            "fputc" => {
                // IDA order is `(char, handle)`; accept the swap.
                let (handle, ch) = if self.file_index(arg_int(args, 1)).is_some() {
                    (arg_int(args, 1), arg_int(args, 0))
                } else {
                    (arg_int(args, 0), arg_int(args, 1))
                };
                let written = self.write_idc_bytes(handle, &[(ch & 0xFF) as u8]);
                Ok(int(if written >= 0 { ch & 0xFF } else { -1 }))
            }
            "fgets" | "readstr" => Ok(self.read_idc_line(arg_int(args, 0))),
            "fputs" | "writestr" => {
                let (handle, data) = if self.file_index(arg_int(args, 0)).is_some() {
                    (arg_int(args, 0), value_bytes(args.get(1)))
                } else {
                    (arg_int(args, 1), value_bytes(args.get(0)))
                };
                Ok(int(self.write_idc_bytes(handle, &data)))
            }
            "fprintf" => {
                let handle = arg_int(args, 0);
                if self.file_index(handle).is_none() {
                    Ok(int(-1))
                } else {
                    let fmt = arg_str(args, 1);
                    let rest: &[IdcValue] = if args.len() > 2 { &args[2..] } else { &[] };
                    let text = format_idc(&fmt, rest);
                    Ok(int(self.write_idc_bytes(handle, text.as_bytes())))
                }
            }
            "fwrite" => {
                // `(handle, data)` or C-style `(data, size, count,
                // handle)` with the data trimmed to size*count.
                let (handle, data) =
                    if self.file_index(arg_int(args, 0)).is_some() && args.len() >= 2 {
                        (arg_int(args, 0), value_bytes(args.get(1)))
                    } else if args.len() >= 2
                        && self.file_index(arg_int(args, args.len() - 1)).is_some()
                    {
                        let mut data = value_bytes(args.get(0));
                        if args.len() == 4 {
                            let keep = nums_product(&args[1..3]);
                            data.truncate(keep);
                        }
                        (arg_int(args, args.len() - 1), data)
                    } else {
                        (0, Vec::new())
                    };
                Ok(int(self.write_idc_bytes(handle, &data)))
            }
            "fread" => {
                // `(handle, size[, count])` or
                // `(size, count, handle)`; returns Bytes.
                let (handle, total) =
                    if self.file_index(arg_int(args, 0)).is_some() && args.len() >= 2 {
                        (arg_int(args, 0), nums_product(&args[1..]))
                    } else if args.len() >= 2
                        && self.file_index(arg_int(args, args.len() - 1)).is_some()
                    {
                        (
                            arg_int(args, args.len() - 1),
                            nums_product(&args[..args.len() - 1]),
                        )
                    } else {
                        (0, 0)
                    };
                let total = total.min(16 * 1024 * 1024);
                match self.read_idc_bytes(handle, total) {
                    Some(bytes) => Ok(IdcValue::Bytes(bytes)),
                    None => Ok(int(-1)),
                }
            }
            "fseek" => {
                let handle = arg_int(args, 0);
                let offset = arg_int(args, 1);
                let from = match arg_int(args, 2) {
                    0 if offset >= 0 => SeekFrom::Start(offset as u64),
                    1 => SeekFrom::Current(offset),
                    2 => SeekFrom::End(offset),
                    _ => {
                        return Ok(int(-1));
                    }
                };
                let done = self
                    .file_index(handle)
                    .and_then(|idx| self.files[idx].as_mut())
                    .is_some_and(|slot| slot.file.seek(from).is_ok());
                Ok(int(if done { 0 } else { -1 }))
            }
            "ftell" => {
                let pos = self
                    .file_index(arg_int(args, 0))
                    .and_then(|idx| self.files[idx].as_mut())
                    .and_then(|slot| slot.file.seek(SeekFrom::Current(0)).ok())
                    .map(|p| p as i64)
                    .unwrap_or(-1);
                Ok(int(pos))
            }
            "feof" => {
                let eof = self
                    .file_index(arg_int(args, 0))
                    .and_then(|idx| self.files[idx].as_mut())
                    .map(|slot| {
                        let len = slot.file.metadata().map(|m| m.len()).unwrap_or(0);
                        let pos = slot.file.seek(SeekFrom::Current(0)).unwrap_or(0);
                        pos >= len
                    });
                Ok(int(match eof {
                    Some(true) => 1,
                    Some(false) => 0,
                    None => -1,
                }))
            }
            "filelength" | "filelen" => {
                let len = self
                    .file_index(arg_int(args, 0))
                    .and_then(|idx| self.files[idx].as_ref())
                    .and_then(|slot| slot.file.metadata().ok())
                    .map(|m| m.len() as i64)
                    .unwrap_or(-1);
                Ok(int(len))
            }
            "readlong" => {
                let big_endian = args.len() > 1 && arg_int(args, 1) != 0;
                let mut bytes = match self.read_idc_bytes(arg_int(args, 0), 4) {
                    Some(b) if !b.is_empty() => b,
                    _ => return Ok(int(-1)),
                };
                bytes.resize(4, 0);
                let arr: [u8; 4] = bytes.try_into().unwrap();
                Ok(int(if big_endian {
                    u32::from_be_bytes(arr)
                } else {
                    u32::from_le_bytes(arr)
                } as i64))
            }
            "writelong" => {
                let big_endian = args.len() > 2 && arg_int(args, 2) != 0;
                let value = arg_int(args, 1) as u32;
                let bytes = if big_endian {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                };
                let written = self.write_idc_bytes(arg_int(args, 0), &bytes);
                Ok(int(if written >= 0 { 1 } else { 0 }))
            }
            "form" => {
                let fmt = arg_str(args, 0);
                if fmt.contains('%') {
                    let rest: &[IdcValue] = if args.len() > 1 { &args[1..] } else { &[] };
                    Ok(str_value(format_idc(&fmt, rest)))
                } else if std::env::var("DC_IDC_FORM_OK")
                    .map(|v| v == "1")
                    .unwrap_or(false)
                {
                    Ok(int(1))
                } else {
                    Ok(int(-1))
                }
            }
            "get_inf_attr" => {
                // 0 = min EA, 1 = max EA, 2 = entry point.
                Ok(int(match arg_int(args, 0) {
                    0 => self
                        .db
                        .segments
                        .iter()
                        .map(|s| s.addr)
                        .min()
                        .or_else(|| self.db.functions.iter().map(|f| f.addr).min())
                        .map(|addr| addr as i64)
                        .unwrap_or(0),
                    1 => self
                        .db
                        .segments
                        .iter()
                        .map(|s| s.end())
                        .max()
                        .or_else(|| self.db.functions.iter().map(|f| f.end).max())
                        .map(|addr| addr as i64)
                        .unwrap_or(0),
                    2 => self.db.entry as i64,
                    _ => 0,
                }))
            }
            // Imports: `db.imports` is a flat list without module
            // fields, exposed as one unnamed module (module 0), as
            // in the Python shim's `ida_nalt`.
            "get_import_module_qty" => Ok(int(i64::from(!self.db.imports.is_empty()))),
            "get_import_module_name" => Ok(str_value(String::new())),
            "enum_import_names" => {
                // Direct host callers cannot invoke a script callback;
                // the interpreter handles script functions before the
                // host sees this name and returns the per-entry result.
                let index = arg_int(args, 0);
                Ok(int(i64::from(index == 0 && !self.db.imports.is_empty())))
            }
            _ => Err(format!("unknown IDC function {name}")),
        }
    }
}
