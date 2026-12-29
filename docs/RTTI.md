# RTTI recovery: Itanium C++, MSVC, Delphi and Free Pascal

Reference notes for the four RTTI/VMT recovery passes and their
propagation stage in this tree:

- Itanium C++ ABI (`_ZTI`/`_ZTV`/`_ZTS`): [`src/disassembly/rtti/mod.rs`](../src/disassembly/rtti/mod.rs)
- MSVC C++ (`type_info` descriptors, COL, vftables): [`src/disassembly/rtti/msvc.rs`](../src/disassembly/rtti/msvc.rs)
- Delphi (`TObject` VMTs): [`src/disassembly/rtti/delphi.rs`](../src/disassembly/rtti/delphi.rs)
- Free Pascal / Lazarus (`TVmt`, `.lfm`): [`src/disassembly/rtti/fpc.rs`](../src/disassembly/rtti/fpc.rs)
- Propagation into names, typed vtables/globals and decompiler `this`/call
  typing: [`src/disassembly/rtti/propagate.rs`](../src/disassembly/rtti/propagate.rs)

Each recovery pass is a `pub fn apply(db: &mut Database) -> Vec<String>` that
mutates the database in place and returns `[RTTI…]` log lines (the Itanium
module also exposes `recover` as an alias for `apply`). Recovery itself does
not rename functions: recovered classes are added as stub `LocalType`s,
member/virtual functions get marker strings in `debug_locals`, and discovered
vtables may be named in `data_symbols`. `rtti::propagate::apply` then runs
after recovery (from `formats::finalize`) and renames only placeholder slot
targets, creates `<Class>_vtable` types/typed globals, and supplies the
decompiler's `this`/call-argument typing (see §4.1). All passes are heuristic
segment/symbol scans, not decoders of the full runtime metadata, and all are
written to be re-run safely: types, fields, markers, names, symbols,
dispatch-site names and typed globals are deduplicated on a second run (the
recovery log lines are emitted again).

Pointer size and endianness are inferred from `db.isa`/`db.arch` strings, not
from the file header. Itanium uses the most detailed guess (named 64/32-bit
ISAs, `be` suffixes and `big-endian` arch text, defaulting to 8-byte
little-endian); MSVC and Delphi simply use 8-byte pointers when `db.isa`
contains `"64"` and 4-byte pointers otherwise. MSVC and Delphi are
little-endian only.

## 1. Itanium C++ (`src/disassembly/rtti/mod.rs`)

### 1.1 Symbols and layouts

Recovery is driven by symbol names carrying the special-name prefixes
`TV`/`TI`/`TS` (with a tolerated extra leading underscore, Mach-O style):

| Symbol | Object |
|---|---|
| `_ZTV<type>` | vtable for the class |
| `_ZTI<type>` | `std::type_info` object for the class |
| `_ZTS<type>` | the typeinfo name string (mangled encoding, no `_Z`) |

`<type>` is an Itanium type encoding such as `3Foo`, `St9exception` or a
nested `N…E` name. Symbols are collected from `data_symbols`, function names
and imports (with an address), sorted and deduplicated.

`std::type_info` is a vptr plus the name pointer; `__class_type_info` adds
nothing, and `__si_class_type_info` (single public non-virtual base at offset
0) adds a base-class typeinfo pointer. Words are pointer-sized:

| Word | Offset (ptr = pointer size) | Content |
|---|---|---|
| 0 | `0` | typeinfo-class vtable address point |
| 1 | `ptr` | `const char *__type_name` → mangled name, e.g. `"3Foo"` |
| 2 | `2*ptr` | `__si_class_type_info` only: base-class typeinfo pointer |

On LP64 these offsets are 0, 8 and 16. Reading is bounds-checked through
`db.bytes_at`.

A vtable body at `_ZTV` starts with two header words, then the method slots:

| Word | Content |
|---|---|
| 0 | offset-to-top (`i64`, usually 0; nonzero for secondary vtables) |
| 1 | pointer to the `_ZTI` object |
| 2.. | method function pointers |

### 1.2 Class-name decoding

A class name is resolved for a typeinfo object by, in order: reading word 1,
decoding the C string there (up to 512 bytes); looking that pointer up in the
`_ZTS` address→name map (built the same way from `_ZTS` symbol addresses,
falling back to decoding the symbol suffix); then decoding the `_ZTI` symbol
suffix for that address.

Decoding rejects non-class encodings (leading `P`/`R`/`O`/`M`/`F`/`A` —
pointer/reference/member/function/array) and non-class results (builtins,
and the C++ runtime's own `__cxxabiv1`/`__*_type_info` machinery names).
It first tries the normal demangler on a synthesised `_Z<encoding>` (cutting
any parameter list it prints), then falls back to a manual decoder covering
bare `<len><name>` (template arguments dropped), `N…E` nested names,
`St…`/`std::…`, substitutions, the `Sd`/`Si`/`So`/`Ss` stream/string
abbreviations, a leading `K` (const), and builtin type codes.

### 1.3 The `_si` base heuristic

Word 2 is treated as the single-inheritance base only when it is nonzero,
is not the typeinfo's own address, **and** resolves to a plausible typeinfo
name by the same word-1/`_ZTS`/suffix lookup as above. Junk or packed values
are rejected, which is exactly how `__vmi_class_type_info` (multiple/virtual
bases) is excluded: its word 2 is a packed `__flags`/`__base_count` pair that
does not parse as a typeinfo. So multiple/virtual inheritance is not decoded
at all — such classes are still recovered, just with no base.

The vtable for a class is matched by exact `_ZTV` suffix, then by demangled
equality, then by a loose last-`::`-component match.

### 1.4 Vtable bodies, fields and markers

For each distinct `_ZTV` address:

1. Word 0 (offset-to-top) must be readable; its value is otherwise unused.
2. Word 1 must resolve to a class name (typeinfo lookup, then `_ZTV` suffix,
   then the already-recovered class claiming this vtable).
3. Method slots are followed from word 2 while each target is a known
   function start or lies in an executable segment, stopping at the next
   known symbol/function/import boundary above the vtable, after 256 slots,
   or at the first pointer that is neither.

Each slot becomes a field on the class `LocalType`:
`("void*", "slot<N>_<label>", (N + 2) * ptr)`, where `<label>` is the target
function's existing name (never rewritten) or `0x<target>` in hex. Slots
whose target is a known function start also add a `debug_locals` marker
`vtable:<Class>+0x<offset>` (offset from the vtable base, lowercase hex) to
that function. The vtable address is entered in `data_symbols` as
`vtable for <Class>` if that exact pair is absent. Total fields per class
are capped at 64 including `_vptr`.

### 1.5 `_ZTS`-only and stripped recovery

Two weaker paths recover a class name (and a bare `_vptr` type) with no
typeinfo object:

- A `_ZTS`-only name that is also mentioned by a function name (demangled or
  raw name containing the class, or `<last>::`/`::<last>::`/`::<last>(`
  patterns) becomes a `LocalType`.
- In a stripped binary there are no `_ZTI` symbols, but the names may still
  sit in the string table: every entry of `db.strings` whose text carries a
  `ZTS`/`ZTI`/`ZTV` suffix that decodes to a class name creates the type.

Unlike the other two backends, Itanium recovery never scans segments for
typeinfo-shaped data — it needs the symbols (or the extracted strings) to
already be present in the database.

## 2. MSVC (`src/disassembly/rtti/msvc.rs`)

### 2.1 TypeDescriptor

MSVC has no `_ZTI` symbols to start from; recovery scans segment bytes for
`std::type_info` TypeDescriptors (`??_R0…@8`, the `type_info` objects):

```text
+0x00        ptr   pVFTable   full VA of ??_7type_info@@6B@
+ptr         ptr   spare      0 in the file (runtime name cache)
+2*ptr       char  name[]     ".?AV<class>@@", ".?AU<struct>@@",
                              ".?AW4<enum>@@", NUL-terminated
```

The name therefore sits at +16 on 64-bit and +8 on 32-bit. A candidate string
is accepted only when all of the following hold:

- the preceding `2*ptr` header lies in the same segment, with `spare == 0`
  and `pVFTable` either 0 or inside a loaded segment;
- the name is printable ASCII, NUL-terminated within 2048 bytes, and ends
  in `@@`.

The cleaned name is the raw string minus the `.?AV`/`.?AU`/`.?AW4` prefix and
trailing `@`s. That is the whole cleanup: namespaces stay in MSVC `@` order
(`Duck@zoo` for `zoo::Duck`) and templates stay encoded (`?$vector@…`); there
is no `undname` decoding.

### 2.2 CompleteObjectLocator (COL)

`RTTICompleteObjectLocator` (`??_R4…`) points at its TypeDescriptor; the slot
immediately before a vftable (`vftable[-1]`) is a full pointer to the COL.
COL fields are u32s:

| Offset | Field | Notes |
|---|---|---|
| +0x00 | `signature` | 0 = x86 (absolute refs), 1 = x64/ARM64 (RVAs) |
| +0x04 | `offset` | vfptr offset in the complete object |
| +0x08 | `cdOffset` | constructor-displacement offset |
| +0x0C | `pTypeDescriptor` | RTTI 0 — the TypeDescriptor |
| +0x10 | `pClassDescriptor` | RTTI 3 — ClassHierarchyDescriptor |
| +0x14 | `pSelf` | x64 only: RVA of this COL |

Size is 20 bytes on x86, 24 on x64. The database carries no image base, so on
64-bit the base is derived per COL as `base = col_va - pSelf`; a COL is
accepted only when `base + pTypeDescriptor` lands exactly on a recovered
TypeDescriptor **and** `base + pClassDescriptor` lands on a dword of 0 (the
hierarchy-descriptor signature). On 32-bit the fields are absolute VAs checked
the same way. COLs are found by scanning 4-aligned dwords; a COL must fit
wholly in one segment.

**There is no inheritance walk.** RTTI 1/2/3 records (base-class descriptors,
class hierarchy descriptor contents) are not recovered and no base-class
fields or links are emitted — the CHD is used only as the signature check
above when validating a COL.

### 2.3 Vftable discovery and enumeration

A vftable is associated with a COL when a pointer-sized, pointer-aligned slot
holds the COL's VA (so the vftable starts at that slot + `ptr`) and its first
entry points at a known function or into an executable segment — a one-slot
version of the usual radare2/Ghidra run-length checks. Its entries are then
followed consecutively, at most 512, while each points into an executable
segment **and** is a known function start, lies inside a known function, or
is pointer-aligned (a presumed function start not yet recovered). The run
stops at the first non-code value.

Only entries that resolve to a function (`function_index_at`) produce
propagation:

- a `debug_locals` marker `vftable:<Class>+0x<offset>` (offset = `index * ptr`
  from the vftable start, uppercase hex) — the function name is left alone;
- a `("void*", "slot<N>", N * ptr)` field on the class `LocalType`, capped
  at 64 fields total including `_vptr` (deduplicated by field name).

Note the asymmetry: unrecovered-but-aligned entries are counted in the log
line's method count but get no marker/field. The vtable is named in
`data_symbols` as `vtable__` plus the cleaned name with every
non-alphanumeric/non-underscore character replaced by `_`, but only when no
data symbol exists at that address and no name is known for it at all. Enum
descriptors log (and name) a vtable hit but are
never enumerated and gain no slot fields.

Separately, every function whose stored name contains the cleaned class name
—or, for namespaced/template names, its leaf component (`Duck@zoo` → `Duck`,
`?$vector@…` → `vector`)—gets a `rtti-class:<CleanedName>` marker. Enums are
skipped here (they have no methods). This is a plain substring test on the
name as stored; there is no demangling step.

## 3. Delphi (`src/disassembly/rtti/delphi.rs`)

### 3.1 VMT anchor and header

A Delphi class reference (`TClass`) — and an instance's `_vmt` field — points
at the user-defined virtual-method slots (the *anchor*). Behind it, at
negative offsets, sit the fixed `TObject` virtuals and then a run of metadata
slots. Offsets below are in pointer-sized slots from the anchor
(`anchor - N * ptr`), so the byte offsets scale with pointer size:

```text
     legacy  2009+  newer   field
SelfPtr      -19     -22     -25    holds the anchor VA itself
IntfTable    -18     -21     -24
AutoTable    -17     -20     -23
InitTable    -16     -19     -22    instance-initialisation (extended RTTI)
TypeInfo     -15     -18     -21    PTypeInfo (extended RTTI)
FieldTable   -14     -17     -20
MethodTable  -13     -16     -19    published-method table
DynamicTable -12     -15     -18
ClassName    -11     -14     -17    PShortString (length-prefixed name)
InstanceSize -10     -13     -16    u32 cardinal stored in the slot
Parent        -9     -12     -15    reference to the parent VMT variable
fixed         -8     -11     -14    …down to Destroy at -1, then the
                                     user-defined virtuals at the anchor
```

The fixed run is, in order: on Delphi 2009+ `Equals`, `GetHashCode`,
`ToString`, then `SafeCallException`, `AfterConstruction`,
`BeforeDestruction`, `Dispatch`, `DefaultHandler`, `NewInstance`,
`FreeInstance`, `Destroy`. The newer layout has three further slots in that
fixed run. All 11 metadata slots are decoded for real (SelfPtr-confirmed)
layouts; the four header fields used to validate a candidate vary by layout
in the table below:

| Layout | Slots (Self/Name/Size/Parent) | Byte backs |
|---|---|---|
| Delphi 7–2007 (Win32) | 19 / 11 / 10 / 9 | 76 / 44 / 40 / 36 |
| Delphi 2009+ (Win32) | 22 / 14 / 13 / 12 | 88 / 56 / 52 / 48 |
| Delphi 2009+ (Win64) | 22 / 14 / 13 / 12 | 176 / 112 / 104 / 96 |
| Newer Win64 | 25 / 17 / 16 / 15 | 200 (0xC8) / 136 (0x88) / 128 (0x80) / 120 (0x78) |

Pointer size is 8 when `db.isa` contains `"64"`, else 4 (Delphi targets are
Win32/Win64), and everything is little-endian. Counting slots forward from
`SelfPtr` (0) to `Parent` (10), the other metadata slots sit at:
`IntfTable` 1, `AutoTable` 2, `InitTable` 3, `TypeInfo` 4, `FieldTable` 5,
`MethodTable` 6, `DynamicTable` 7, `ClassName` 8, `InstanceSize` 9,
`Parent` 10. Their byte backs are thus {-72, -68, -64, -60, -56, -52, -48,
-44, -40, -36} on Win32 legacy and {-168, -160, -152, -144, -136, -128,
-120, -112, -104, -96} on Win64 2009+ (Embarcadero docwiki, "Internal Data
Formats (Delphi)"; `deltics/delphi.libs` `rtl/Deltics.VMT.pas:201-224`).

The optional tables reached through those slots are decoded with checked
reads and capped entry counts (512 entries, 4096 bytes per published-method
entry): `vmtFieldTable` = `u16 Count; ptr ClassTab; Count * {u32 Offset;
u16 TypeIndex; ShortString Name}`; `vmtMethodTable` = `u16 Count; Count *
{u16 Size; ptr CodeAddr; ShortString Name; trailer}`; `vmtDynamicTable` =
`u16 Count; Count * {u16 Index; ptr CodeAddr}`; `vmtTypeInfo` =
`{u8 Kind; ShortString Name}` (`undelphi` `src/fields.rs`, `src/methods.rs`,
citing Delphi 6 `Classes.pas` and RAD Studio 10 Seattle `System.TypInfo`).

### 3.2 Class names (ShortStrings) and header checks

The `ClassName` slot points at a Pascal ShortString: a length byte followed
by that many name bytes. Accepted names are at most 100 bytes, start with a
letter or `_`, and continue with alphanumerics, `_`, `.` or `$` (the dot
allows nested names such as `TList.TEnumerator`).

A header at a candidate anchor is accepted when:

- the `ClassName` slot yields a plausible ShortString name (either directly,
  or via a pre-scanned map of every plausible ShortString in any segment —
  the byte after a scanned name must not extend it, rejecting truncated
  decodings of longer strings);
- `InstanceSize` (read as the low u32 of its slot) is nonzero, below 1 MiB,
  and a multiple of the pointer size;
- `Parent` is 0 or points inside a loaded segment.

### 3.3 The two discovery passes

1. **Strong pass.** At every pointer-aligned VA, the `SelfPtr` slot of one of
   the real layouts above must contain that VA itself — the decisive
   self-reference test — plus the header checks above, plus at least 2
   consecutive code pointers (known function or executable segment) starting
   at the anchor. Method runs are capped at 4096 entries.
2. **Fallback pass (no SelfPtr needed).** Plausible ShortStrings are collected
   first; then each maximal run of ≥ 3 code pointers is tried as a method
   table. The anchor may sit up to 16 slots into the run (the run can start
   inside the fixed `TObject` virtuals), and the header is tried at the real
   layouts and at two compact ones immediately before the anchor:
   `ClassName, InstanceSize, Parent` in real order (backs 3/2/1), or listed
   as `InstanceSize, Parent, ClassName` (backs 3/2/1 for size/parent/name).
   One candidate per run; the strong pass wins on conflicts (candidates are
   deduplicated by anchor, strong entries inserted first).

The whole pass is gated on a Delphi marker: the compiler string, an import
name, or a stored string containing (case-insensitively) `delphi`,
`borland`, `sysutils`, `.bpl` or `vcl`, or a string that looks like a class
name (`T` + uppercase + identifier characters). With no marker, `apply` is a
no-op even if VMT-shaped data is present.

### 3.4 Parent resolution

The `Parent` slot is resolved against the recovered candidates: directly
when it holds a parent anchor, or indirectly by one dereference when it holds
the address of the variable holding the parent anchor (the real Delphi
encoding). In logs an unresolved nonzero parent shows as `@0x<word>` and a
zero parent as `-`. A parent that itself recovered no candidate (e.g. it has
fewer than 3 virtuals) therefore shows as its unresolved `@VA`.

## 4. Propagation into the database

All three backends create `LocalType`s deduplicated by name (first creator
wins), append markers to `Function.debug_locals` (deduplicated), and return
log lines. They differ in the stub type, the slot fields, the marker format
and whether `data_symbols` is touched:

| | Itanium | MSVC | Delphi |
|---|---|---|---|
| Stub `LocalType` | `size: 8`, fields `[("void**", "_vptr", 0)]` | class/struct as Itanium; enum `size: 4`, `[("int", "_value", 0)]` | `size: InstanceSize` (at least one pointer), `[("Pointer", "_vmt", 0)]` |
| Slot fields | `void* slot<N>_<label>` at `(N+2)*ptr` — i.e. including the two vtable header words; cap 64 total | `void* slot<N>` at `N*ptr` (vtable-relative), only for function-matched entries; cap 64 total | `Pointer <field>` at the decoded `vmtFieldTable` offset, `Pointer method_<ADDR hex>` at `ptr + N*ptr` for ≤ 32 virtual methods and `Pointer method_<name>` at synthetic slots after them for `vmtMethodTable`; 64 fields total |
| `debug_locals` markers | `vtable:<Class>+0x<off>` on exact function-start slot targets | `vftable:<Class>+0x<off>` on function-matched entries; plus `rtti-class:<Class>` on functions whose name mentions the class/leaf | `delphi-method:<Class>` on exact virtual-method addresses, plus `delphi-method:<Class>.<Method>` on published-method addresses |
| `data_symbols` | adds `<vt_addr> → "vtable for <Class>"` | adds `<vt_addr> → "vtable__<sanitised>"` only if the address is currently unnamed | adds `<anchor> → "vmt__<sanitised>"` only if the VMT anchor is currently unnamed |

Published-method names (`Class.Method`) rename only placeholder `sub_<addr>`
functions, mirroring Itanium/MSVC's rule that an existing descriptive name is
left intact. Text DFM resources in PE RCDATA (type 10) or `*.dfm` leaves emit
concise `[DFM]` load messages with the form class, component count and a few
property samples; no `LocalType` or `data_symbols` are invented for DFM
components (they have no address in the binary).

Free Pascal adds a fourth column to the table above: `_vmt` plus synthetic
`method_<ADDR>` fields for user virtuals (beyond `vDestroy`..`vToString`) and
`method_<name>` fields for `vmtMethodTable` published methods, capped at 32
virtual fields / 64 total; `debug_locals` markers `fpc-method:<Class>` and
`fpc-method:<Class>.<Method>`; `vmt__<sanitised>` at the VMT base when unnamed.
Its `LocalType.size` comes from `vInstanceSize`. Text `.lfm` resources emit
`[Lazarus]` load messages; standalone `.lfm` via `--header` also adds the
form/component classes to `db.local_types`.

The Itanium and MSVC stub sizes are placeholders (8), not recovered object
sizes; only Delphi carries a real instance size, from its `InstanceSize`
slot. MSVC slot offsets are vtable-relative (slot 0 at offset 0), Itanium
offsets include the offset-to-top/RTTI header words, and Delphi method-field
offsets are synthetic (`_vmt` first, then one slot per method) — the three
conventions should not be conflated.

### 4.1 Propagation (`rtti::propagate::apply`, run at load)

The propagation pass consumes the recovered dispatch sites, markers,
`LocalType`s and data symbols and makes bounded changes:

- **Method names.** Slot targets that are still placeholders (`sub_<addr>`
  or empty) are renamed `<Class>::method_<N>`, where `N` is the slot ordinal:
  Itanium method slot index (`slot_offset / ptr - 2`), MSVC vftable index
  (`slot_offset / ptr`), Delphi anchor ordinal, or FPC user-virtual ordinal
  (after the 12 header slots and 13 fixed `TObject` slots). Existing
  descriptive names and published Delphi/FPC `Class.Method` renames are
  never overwritten; a candidate name collision leaves the placeholder
  alone. Explicit `Database::dispatch_sites` entries with an empty
  `method_name` are updated to the same name, and Itanium class
  `slot<N>_<label>` field labels follow the rename.
- **Typed vtables/globals.** For each recovered vtable/vftable/VMT whose
  symbol address is known (Itanium `vtable for <Class>`, MSVC
  `vtable__<sanitised>`, Delphi/FPC `vmt__<sanitised>`), a synthetic
  `<Class>_vtable` `LocalType` is created (first creation wins) with method
  fields typed `void (*)(<Class> *)` at the recovered slot offsets (plus
  `long offset_to_top`/`void* typeinfo` header fields for Itanium, and the
  12 documented FPC `TVmt` header fields for FPC). Fields are capped at 64.
  The class `_vptr`/`_vmt` field type becomes `<Class>_vtable *`, and
  `Database::data_types` gets `(vtable_addr, "<Class>_vtable")`.
- **Decompiler typing.** Markers produced by recovery (`vtable:`,
  `vftable:`, `delphi-method:`, `fpc-method:`) prove a function is a method
  of that recovered class. `apply_header_fidelity` types its implicit
  first argument as `<Class> *this` (prototype/header and body `aN` ->
  `this`) even without a header prototype, and member rewrites use the
  class `LocalType` on exact offsets. In callers,
  `rtti_call_arg_types`/`rtti_call_arg_types_from_lines` type simple call
  arguments as `<Class> *` only when the callee is a recovered vtable
  target (direct call) or when an indirect virtual-call slot resolves to
  one recovered class after narrowing by the enclosing function's RTTI
  class context. Ambiguous slots and unprovable receivers are left alone;
  no call is rewritten into `obj->method(args)` and no signature/return
  type is fabricated for method slots.

## 5. Log line formats

Hex in Itanium lines is lowercase (`0x{:x}`); MSVC and Delphi lines use
uppercase (`0x{:X}`).

Itanium (`[RTTI] …`):

```text
[RTTI] recovered class {name} (typeinfo @0x{addr:x}, base {name|@0x{addr:x}|-}, vtable {0x{addr:x}|-})
[RTTI] (stripped) class name {name} (@0x{addr:x})
[RTTI] vtable for {name} @0x{addr:x}: {n} methods
```

MSVC (`[RTTI-MSVC] …`; both classes and structs log as "recovered class"):

```text
[RTTI-MSVC] recovered class {cleaned} (descriptor @0x{va:X})
[RTTI-MSVC] recovered enum {cleaned} (descriptor @0x{va:X})
[RTTI-MSVC] raw name "{raw}" (descriptor @0x{va:X})          ; only when the cleaned name contains '@' or "?$"
[RTTI-MSVC] COL for {cleaned} @0x{col:X} (descriptor @0x{va:X})
[RTTI-MSVC] vtable for {cleaned} @0x{va:X} (COL @0x{col:X}, descriptor @0x{va:X})                     ; enums only
[RTTI-MSVC] vftable for {cleaned} @0x{va:X}: {n} methods (COL @0x{col:X}, descriptor @0x{va:X})       ; n = enumerated entries
```

Delphi (`[RTTI-Delphi] …`):

```text
[RTTI-Delphi] recovered class {name} (VMT @0x{anchor:X}, parent {name|-|@0x{word:X}}, {n} methods)
[RTTI-Delphi] class {name} has {n} methods; method fields omitted (cap 32)   ; only when n > 32
[RTTI-Delphi] class {name}: field table @0x{va:X} ({n} fields), method table @0x{va:X} ({n} methods), ...   ; when metadata tables are present
[DFM] {res}: {kind} {name} of {class} ({n} properties, {m} components; sample: ...)   ; text DFM PE resources
```

Free Pascal / Lazarus (`[RTTI-FPC] …`, `[Lazarus] …`):

```text
[RTTI-FPC] recovered class {name} (VMT @0x{va:X}, parent {name|-|@0x{word:X}}, {n} virtuals, {m} published methods)
[RTTI-FPC] class {name} method table @0x{va:X} ({m} methods)                        ; when present
[Lazarus] {res}: {kind} {name} of {class} ({n} components, {p} properties; sample: ...)   ; text LFM resources / --header
```

Propagation (`[RTTI] …`; no line on a no-op second run):

```text
[RTTI] named method {Class}::method_{N} @0x{ea:x}
[RTTI] typed vtable for {Class} @0x{addr:x} as {Class}_vtable
```

## 6. Limitations

Common:

- Everything is heuristic. Pointer size (and, for Itanium, endianness) is
  guessed from `db.isa`/`db.arch` text with a little-endian 64-bit default,
  segment bytes must already be loaded, and plausible-looking data can
  produce false positives that the validation checks only partially exclude.
- Re-running a pass re-emits its log lines; only the database objects are
  deduplicated.
- Caps: Itanium 256 vtable slots and 64 type fields; MSVC 2048-byte names,
  512 vftable entries and 64 type fields; Delphi 4096-entry method runs and
  32 per-method fields (fields omitted above that, with a log line);
  propagation caps synthetic vtable types at 64 fields.

Propagation residuals:

- Method-slot signatures/returns are not recovered: `<Class>_vtable` method
  fields are `void (*)(<Class> *)` only, with no argument list or calling
  convention beyond the provable receiver pointer. Synthetic types are only
  created when the vtable/VMT address is already named by a recovered data
  symbol; unnamed shards, secondary vtables and vtables whose symbol kept a
  different loader name get no typed global.
- `Database::data_types` is transient (not serialized in projects). The
  decompiler does not consume it yet for general global expression typing.
- `this` typing and call-argument typing require the RTTI method marker or
  a unique dispatch slot; ambiguous/unknown receivers are not forced, and
  indirect virtual calls stay as indirect text with annotations rather than
  `obj->method(args)`. `types::infer_types` still does not use `local_types`
  as a general type lattice.
- Renaming is one-shot by design (a second pass sees an already-non-
  placeholder name); it does not demangle MSVC `@`/template names or
  recover `__vmi` base classes.

Itanium:

- **Stripped binaries rely on strings.** With no `_ZTI`/`_ZTV` symbols, the
  only recovery is a class name found as a `db.strings` entry carrying a
  decoded `ZTS`/`ZTI`/`ZTV` suffix, or a `_ZTS` name corroborated by a
  method name. There is no segment scan for typeinfo objects, so tightly
  stripped binaries typically yield only bare `_vptr` stubs (or nothing).
- `__vmi_class_type_info` is not decoded: multiple/virtual inheritance
  produces no base, and secondary-vtable structure beyond the slot run is
  not modelled.
- A vtable slot run stops at the next known symbol/function/import boundary,
  so slots past a neighbouring symbol are not followed even if they are
  valid; likewise a slot pointing outside executable segments and known
  functions ends the run.
- Manual name decoding drops template arguments; builtin and runtime-machinery
  typeinfos are filtered out rather than recovered.

MSVC:

- **No inheritance walk.** RTTI 1/2/3 (base descriptors and the class
  hierarchy descriptor contents) are not parsed and no base classes are
  emitted; the hierarchy descriptor is only checked for a zero signature
  dword while validating a COL.
- The image base is derived per COL from `pSelf`, so a COL is missed when
  its `pSelf`, TypeDescriptor or hierarchy signature does not check out, and
  a COL split across segments is never seen. Descriptor names over 2048
  bytes (long template encodings) are skipped.
- A vftable needs an aligned COL-pointer slot with a code-looking first
  entry, and enumeration stops at the first non-code slot, which truncates
  tables whose later entries are unrecovered or non-aligned thunks.
- Names are not demangled: `LocalType` names keep the MSVC `@` order and
  template encodings, and the `rtti-class:` tagging is a substring match on
  the stored function name.

Delphi:

- **Extended RTTI types and signatures are not resolved.** The published
  field/method table entries are decoded for names, offsets and code
  addresses, but `TypeIndex` field types and published-method parameter
  trailers are ignored; `LocalType` field types are set to `"Pointer"`.
  Binary `TPF0` DFM resources are reported but not decoded.
- **Fewer than 2 / 3 virtuals are missed.** The strong pass needs at least 2
  consecutive user virtual methods and the fallback 3, so classes adding
  fewer (including `TObject` itself) are not recovered, and such a class as
  a parent shows only as its unresolved `@VA` in logs.
- Free Pascal (FPC) uses a separate VMT layout (`rtl/inc/objpash.inc`:
  `vInstanceSize`, `-vInstanceSize`, `vParentRef`, `vClassName`, ...,
  `vmtMethodStart` at slot 12) recovered by
  [`src/disassembly/rtti/fpc.rs`](../src/disassembly/rtti/fpc.rs). It is
  gated on FPC/RTL/Lazarus markers, checks the negative size sanity slot
  and a run of virtual-method code pointers, and prefers FPC over the
  Delphi fallback when FPC classes are recovered. FPC field tables,
  extended method tables (`TVmtMethodExTable`) and binary `.lfm` forms
  are not decoded.
- Recovery requires a Delphi marker (compiler/import/string evidence, §3.3);
  marker-less binaries are skipped entirely. Accepted names are capped at
  100 bytes and `InstanceSize` must be a nonzero pointer multiple below
  1 MiB, read as the low u32 of its slot.
