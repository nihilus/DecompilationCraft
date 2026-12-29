# Wine IDA shim implementation

How native Windows IDA plugin DLLs run inside DecompilationCraft without an
IDA installation. Sources: `tools/wine-ida-shim/shim.c` (the shim, built as
`ida64.exe` for EA64 plugins and `ida.exe` for EA32 ones),
`src/plugins/wine.rs` (the host side, `WinePlugin`), and
`tools/wine-ida-shim/ida_api_coverage.md` (export census). This document
describes the architecture and its limits; it is not a claim that the shim
emulates IDA semantics — it does not (see "Honest limits").

## Process model

### Why the shim is named `ida64.exe` / `ida.exe`

IDA plugin DLLs import their API (`get_bytes`, `msg`, `decompile`, ...) from
the IDA host image, not from a link library. The Windows loader therefore
binds plugin imports to the exports of an image named `ida64.exe` (EA64
plugins) or `ida.exe` (EA32 plugins). The shim uses that: it is a small
MinGW-w64 executable literally named after the host image the plugin imports
from, whose export table is the IDA API subset, so plugin imports resolve to
shim code (the same trick HexCraft's X-Tension shim uses for `XWF_*`
exports). `tools/wine-ida-shim/build.sh` builds both variants from the same
`shim.c` and produces `libida64.a` from `ida64.def` and `libida32.a` from
`ida32.def` for linking plugins.

Both variants are x86-64 PEs. The EA64 build (default) types EA
parameters/returns and fabricated-struct EA fields as `shim_ea_t` =
`unsigned long long`; the EA32 build (`-DSHIM_EA32=1`) types them as
`shim_ea_t` = `uint32_t`, matching `ea_t` in IDA <= 8.4 `ida.exe` plugins.
Since IDA 7.0 both host images are x64 PEs — only the `ea_t` width differs —
so EA32 support does not mean i386 support: true i386 (PE32) plugins for
IDA <= 6.95 are **not** supported (the shim is an x64 image and reads the
64-bit SDK `plugin_t` layout in both variants).

### Host side (`WinePlugin::load`, `src/plugins/wine.rs`)

1. The DLL path must pass a PE check (`MZ` magic + `PE\0\0` at the header
   offset); anything else is rejected before spawning.
2. The shim kind is selected by the plugin's import DLL name: the first
   `ida.exe` (EA32) or `ida64.exe` (EA64) import descriptor (case-insensitive,
   descriptor order) wins, falling back to a byte search for the
   `ida.exe\0`/`ida64.exe\0` strings (earliest occurrence), then to EA64 —
   the host cannot tell the variants apart by PE machine type because both
   are x86-64 PEs. The shim binary is then located for that kind via
   `$DECOMPILATIONCRAFT_IDA_SHIM` (an existing override wins over
   import-based selection, and its width follows the override's file name:
   `ida.exe` = EA32), else `<exe-dir>/tools/wine-ida-shim/build/<name>`,
   `<exe-dir>/<name>`, `tools/wine-ida-shim/build/<name>`, or `<name>` in the
   working directory, where `<name>` is `ida64.exe` or `ida.exe`.
3. It is spawned directly on Windows, or as `wine <shim> <dll>` (binary
   overridable via `$WINE`) on Linux/macOS. stdin/stdout are piped, stderr
   is discarded. A reader thread forwards stdout lines into an mpsc channel.
4. The host waits up to 120 s for the shim's `ready` line
   (`ready\t<flags>\t<version>\t<wanted_name>`), which supplies the plugin
   identity shown to the user. While waiting for any lifecycle marker,
   `read_until` still answers interleaved `api ...` requests immediately —
   plugin `init`/`run` code calls IDA API functions synchronously, so an
   `api` line can arrive at any point and must never block the lifecycle
   exchange. `log <text>` lines are collected into init/run logs.

### Shim side (`main()` in `shim.c`)

1. `LoadLibraryA(argv[1])` loads the plugin DLL; `GetProcAddress(mod,
   "PLUGIN_ENTRY")` must succeed and return a non-NULL `plugin_t*`, else
   the shim prints `error ...` and exits with code 2.
2. It prints `ready\t<flags>\t<version>\t<wanted_name>` from the `plugin_t`
   (see offsets below) and enters a line loop on stdin (stdout is
   unbuffered). Commands are `dbinfo`, `cursor`, `seg`, `xref`, `func`,
   `names`, `init`, `run <arg>`, `decompile <func>` (+ lines + `.`), `term`,
   `quit`; anything else gets `error unknown-command`.
3. Lifecycle replies are single lines: `names-ok <n>`, `init-result <rc>`,
   `ran`, `decompile-lines` ... `decompile-done`, `termed`.
4. On `term` the host sends `quit`, then kills and reaps the child.

### `PLUGIN_ENTRY` and the `plugin_t` layout

```c
typedef plugin_t *(__fastcall *plugin_entry_t)(void);   // PLUGIN_ENTRY
```

`entry()` returns a pointer to the 64-bit IDA SDK `plugin_t`
(`pro.h` layout, `shim.c` lines 14-47):

| Offset | Field | Type |
|---|---|---|
| 0 | `flags` | `int` |
| 8 | `comment` | `const char*` |
| 16 | `help` | `const char*` |
| 24 | `wanted_name` | `const char*` |
| 32 | `version` | `int` |
| 40 | `init` | `uintptr_t (__fastcall *)(void)` — legacy `int` or plugmod pointer |
| 48 | `term` | `void (__fastcall *)(void)` |
| 56 | `run` | `void (__fastcall *)(int)` |

Only `flags`, `version`, `wanted_name` are read for `ready`; `init`'s
return word (offset 40) decides legacy vs plugmod dispatch (next sections).

## Seed protocol

All seeding happens in `WinePlugin::init` (host) **before** the `init`
command, because plugin initializers already call API functions
(`get_bytes`, `get_cmt`, `get_name`). Seeding and the `api` round-trips it
enables are synchronous: the shim writes a request line, flushes, and reads
one reply line (`api_roundtrip`, 8192-byte buffer) before returning control
to the plugin.

Host → shim seed lines, in order:

| Line | Meaning |
|---|---|
| `cursor <eahex>` | Current cursor EA (`BADADDR` allowed). Answers `get_screen_ea()` shim-side. |
| `dbinfo <is64> <isbe> <min_ea> <max_ea> <entry_ea>` | `is64`/`isbe` are `0`/`1`; the rest hex. Drives `get_inf_*`, `get_bitness`, endianness of `get_word`/`get_dword`/`get_qword`. |
| `seg <start_hex> <end_hex> <perm_dec> <name...>` | One per segment, in context order. |
| `xref <from_hex> <to_hex> <type_dec>` | One per xref. Shim keeps `type != 0` = cref, `type == 0` = dref. |
| `func <start_hex> <end_hex> <name...>` | One per function. Ranges come from `ctx.func_ranges`, or are derived: end = next function symbol, else the containing segment's end. |
| `names <n>` then n × `<addrhex> <name...>` | Symbol table. Shim replies `names-ok <n>` when loaded. |

Names/comments are flattened to one line on the host side
(`single_line` replaces `\n`/`\r` with a space); the name is the rest of the
line after the address, so spaces in names survive.

The host keeps its own `Session` copy of the same data (memory segments,
comments, heads, pseudocode, segments, names, seeded bitness) and answers
`api` requests from it — the shim only sees what the seeds (readable through
seeded-table exports) and `api` replies carry. There is no live connection
back to an IDB: the snapshot is taken once at `init`.

After the seeds: `init` → `init-result <rc>` (`0` = keep, `-1` = unload,
host maps that to `PluginDecision::Keep`/`Unload`), then per use `run 0` →
`ran`, an optional Hex-Rays `decompile <funcname>` + pseudocode lines + `.`
→ `decompile-lines` ... `decompile-done`, and finally `term` → `termed`,
`quit`.

Renames and comments made by the plugin are **not** applied live: the host
queues them (`pending_renames` / `pending_comments`, drained via
`take_renames()` / `take_comments()`). The shim additionally records a
`set_name` into its local symbol table on an `ok` reply, so later
`get_name` calls in the same session see it.

## API verbs (`api ...` shim → host)

Every `api` request is answered immediately (never collected) with one
reply line `ok`, `ok <payload>`, or — for `decompile_text` and `microcode`
only — a multi-line reply. The host parses `api <verb> ...`; addresses are
hex (`<eahex>`, optional `0x`), counts/values decimal unless noted.

| Verb | Shim caller(s) | Request | Host reply | Notes |
|---|---|---|---|---|
| `get_bytes` | `get_bytes`/`get_byte`/`get_word`/`get_dword`/`get_qword` and the `get_db_*`/`get_full_*`/`get_wide_*`/`get_*bit`/`get_original_*` aliases (via `fetch_bytes`) | `api get_bytes <eahex> <len>` | `ok <hex>` (bare `ok` = no bytes) | Host slices the memory segment containing `ea`, truncating at its end. Shim hex-decodes pairs (skipping non-hex). Width helpers return 0 on a short fetch; `get_word`/`get_dword`/`get_qword` honour seeded `db_isbe`, `get_wide_*` are always little-endian. EA/length are formatted `%llx`/`%llu`. |
| `insn_text` | `print_insn_mnem`, `decode_insn` (stashes for reuse), and shim-side operand parsing | `api insn_text <eahex>` | `ok <mnemonic>\t<operands>` (bare `ok` = unknown) | Split at the first tab into mnemonic/operands stash. `print_insn_mnem` copies ≤63 chars + NUL (caller buffer assumed ≥64 bytes, as in typical SDK usage). |
| `insn_len` | `get_item_size`, `decode_insn` length | `api insn_len <eahex>` | `ok <dec>` | Host: head-table length, else `ok 0`. Shim treats ≤0/unparseable as failure and falls back to 4. |
| `next_head` / `prev_head` | `next_head(ea[,maxea])` / `prev_head(ea[,minea])`; `get_item_head` composes two round-trips | `api next_head <eahex> 1` (idem `prev_head`) | `ok <addr_hex>` or `ok <BADADDR>` | Second SDK argument is always the literal `1` and ignored host-side. Host: next head strictly greater / previous head strictly smaller than `ea`, over the sorted head table. Shim parses hex, or the literal word `BADADDR` (host prints `u64::MAX` decimal there — both forms accepted). `get_item_head(ea)`: `prev_head(ea)`, then `next_head(prev)==ea ? ea : prev`, fallback `ea`. |
| `get_flags` | `get_flags`/`get_full_flags`; `is_code`/`is_data` derive from it | `api get_flags <eahex>` | `ok <dec>` | Host returns 2048 iff `ea` is a known head, else 0. Shim fallback on any non-`ok`/unparseable reply (older host): `insn_text` success → 2048, else 0. `is_code = flags & 2048` (IDA `FF_CODE 0x800`); `is_data = !is_code && get_item_size>0` — and since the shim's item size never returns 0, `is_data` ≈ `!is_code` locally. |
| `search_bytes` / `search_bytes_mask` | `find_bytes(ea, pat, len)` uses `search_bytes`; `find_binary`/`search_binary` parse the IDA pattern shim-side and use `search_bytes_mask` | `api search_bytes <eahex> <hexbytes>` / `api search_bytes_mask <origin_hex> <hex> <maskhex> <start_hex> <end_hex>` | `ok <addr_hex>` or `ok <BADADDR>` | Host: even-length hex pattern (≤4096 bytes); search starts at `ea`/`origin` in its segment, then follows later segments in address order (masked variant honours SEARCH_UP via wire start/end order). Shim returns `BADADDR` on no reply/empty/unparseable/oversized pattern. |
| `operand_value` / `operand_type` | (protocol verbs; see note) | `api operand_value <eahex> <op>` / `api operand_type <eahex> <op>` | `ok <dec>` | Host: splits operands at top-level commas (commas inside `[...]`, `{...}`, `(...)` don't split); value = first integer literal (`0x..`, `-..`, decimal; digits inside register-like tokens ignored), else 0. Type: 3 = contains `[` (memory), 1 = whole-token integer (immediate), 2 = register token, else 0. **Note:** the shim's exported `get_operand_type`/`get_operand_value` do *not* use these verbs — they parse the stashed `insn_text` operand string shim-side with different approximate codes (1 = register, 2 = `[...]`, 4 = `reg+imm`, 5 = immediate, 7 = label/near, 0 = void; values from `0x`/decimal/label trailing hex, 0 for registers). Two divergent approximations exist; neither is real `insn_t` decoding. |
| `set_name` | `set_name`, `set_name_ex`, `set_func_name` | `api set_name <eahex> <name...>` | `ok` | Host queues a pending rename (the `set_func_name` spelling is also accepted host-side). Shim records the name locally on `ok`; flags argument is ignored (2-arg callers leave it undefined). Returns 1 on `ok`, else 0. |
| `set_cmt` | `set_cmt` | `api set_cmt <eahex> <repeat_dec> <text...>` | `ok` | Host queues a pending comment and drops the repeat digit. Shim returns 1 iff reply is `ok`. Counterpart read path: `get_cmt` → `api get_cmt <eahex>` → `ok [text]` (single-lined host-side). |
| `decompile_text` | `decompile`/`decompile_func`, SDK 9.x overloads, cfunc builder | `api decompile_text <eahex>` | `ok <nlines>` + n raw pseudocode lines | Multi-line verb. Host resolves text by exact EA, else the containing function range's start, else the nearest preceding pseudocode address. Shim reads the lines and builds a real-layout IDA 9.5 `cfunc_t` shell via `shim_build_cfunc` (8 rotating slots; per-line `sv`/ctree stubs; `mba` from `gen_microcode`; `NULL` on non-`ok` reply or EOF). Lines beyond caps are still consumed to stay in sync. |
| `microcode` | `gen_microcode` / `shim_build_cfunc` | `api microcode <eahex>` | `ok <nlines> [<func_ea_hex>]` + n `BLOCK`/`INSN` wire lines | Multi-line verb. Host resolves wire text like decompile text (exact EA, containing start, nearest preceding). Shim builds real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` from the wire (synthetic single `m_nop` block fallback when the host supplies no microcode for `ea` or parsing fails). |
| `jumpto` | `jumpto(ea, seg)` | `api jumpto <eahex>` | `ok` | Segment argument ignored. Host stores the target as `session.cursor_ea`; shim returns 1 on `ok`. (The shim's `get_screen_ea()` still answers the seeded cursor, not this target.) |
| `get_func_attr` | (protocol handler only; shim export answers locally from the seeded func table) | `api get_func_attr <eahex> <attr_dec>` | `ok <dec>` | Host: attr 0 = start, 1 = end, 6 = size, else 0; the shim does not send this verb. |
| `generic` | generated generic exports (below) | `api generic <funcname> <a1hex> <a2dec>` | `ok <dec> [string]` | 1128 generated bodies (1056 `shim_generic` + 72 `shim_generic_buf`); 522 of the 1128 names match no `generic_reply` family and receive bare `ok 0`. See "Generated functions and the `generic` verb". |
| `mutate` | generated write-shaped exports (369 `shim_mutate` bodies) | `api mutate <name> <a1hex> <a2dec> <a3hex> [<text>]` | `ok <dec> [string]` | Host records every request in `pending_mutations` and applies clear rename/comment/func-seg-range/xref semantics; many recorded only. Verdict drives return, documented default on miss. |
| `patch_bytes` | `patch_*`/`put_*`/`create_*` | `api patch_bytes <eahex> <hexbytes>` | `ok 1` / `ok 0` | Applies bytes to the host snapshot (no real IDB item created); shim returns 1 on `ok` else 0. |
| `del_items` | `del_items(ea, flags)` | `api del_items <eahex> <flags_dec>` | `ok 1` / `ok 0` | Host removes session heads of the item containing `ea`; shim ignores `n`, forwards `flags`, returns 1 on `ok` other than `ok 0`. |
| (unknown verb) | — | — | `ok` | Host default. Beware: shim-side `reply_payload` treats any non-`ok` line as the payload itself, so a host `error ...` line is silently consumed as data by most callers. |

Related non-`api` traffic in the same line stream: `msg`/`warning`/`info`/
`qprintf` become `log <text>`; `ask_yn` → `api ask_yn <def>` → `ok <0|1>`
(default echoed); `ask_str` → `api ask_str` → bare `ok` host-side.

## Plugmod ABI detection (Itanium vs MSVC)

Modern IDA C++ plugins don't use the legacy `plugin_t.run`/`term` slots:
their `init()` returns a `plugmod_t*` object whose virtual `run()` and
deleting destructor must be dispatched through its vtable. The shim treats
the `init` return word (offset 40, read as `uintptr_t`) as:

| `init()` return | Meaning |
|---|---|
| `(uintptr_t)-1` or zero-extended `0xffffffff` | Unload (`init-result -1`). |
| `0`, `2` (`PLUGIN_KEEP`), or any other value ≤ `0x10000` | Keep, no object; legacy `run`/`term` pointers are used. |
| `> 0x10000` | A plugmod object pointer; stored as `g_plugmod`, ABI detected immediately. |

### Vtable layouts

`vtbl = *(void ***)obj` (first word of the object). Both the object word and
every vtable slot read are preceded by a `VirtualQuery`-based readability
check (`ptr_readable`: committed, readable pages; MinGW has no
`__try`/`__except`), and function slots additionally must be executable
(`ptr_executable`). On any doubt the shim logs a `log [shim] plugmod ...`
line (collected host-side into init/run logs) and falls back to the legacy
pointers instead of calling through a guessed slot.

| | Itanium (MinGW/GCC) | MSVC |
|---|---|---|
| `vtbl[-2]` | offset-to-top: 0 or small (± < `0x100000`) | not part of the layout (plausibility only) |
| `vtbl[-1]` | `type_info*`: word0 = readable (__class_)type_info vtable ptr, word1 = printable mangled name (≤128 chars, e.g. `"6MyPlug"`) | COL pointer: first dword = 0 (x86) / 1 (x64) |
| extra signal | — | `COL+16` = TypeDescriptor*; its `name[]` (after 2 pointer words) printable |
| `vtbl[0]` | complete destructor | scalar deleting destructor |
| `vtbl[1]` | deleting destructor | `run` |
| `vtbl[2]` | `run` | — |

### Detection order (`detect_plugmod_abi`)

Precondition: `vtbl[-2..1]` (4 words) readable, else `UNKNOWN`. Then, with
`offset_ok` (small offset-to-top), `ti_vtbl_ok` + `itanium_name_ok` (the
type_info pair), and `col_sig_ok` + `msvc_typedesc_ok` (the COL pair):

1. Strong Itanium wins first: `itanium_name_ok && ti_vtbl_ok && offset_ok`
   → Itanium. (This prevents the low half of a type_info vtable pointer,
   read as a dword, from faking a COL signature 0/1.)
2. `col_sig_ok && !itanium_name_ok` → MSVC.
3. `col_sig_ok && msvc_typedesc_ok` → MSVC.
4. `itanium_name_ok && offset_ok` → Itanium.
5. Otherwise `UNKNOWN` — log and do not dispatch guessed slots.

The result is cached (`g_plugmod_abi`, re-detected by `plugmod_ensure_abi`
if still unknown at dispatch time). Dispatch:

- **run**: MSVC → `vtbl[1]`, Itanium → `vtbl[2]`, called as
  `fn(self, arg)` (`__fastcall`). If no object, unknown ABI, unreadable
  vptr or bad slot → fall back to `plugin_t.run(arg)`.
- **term**: MSVC → `vtbl[0]` as scalar-deleting destructor `fn(self, 1)`;
  Itanium → `vtbl[1]` as deleting destructor `fn(self)`. On success the
  legacy `plugin_t.term` is **not** also called. On failure the object is
  leaked (`g_plugmod = NULL`) and legacy `term` runs.

### Hex-Rays decompile callback (verified variadic SDK convention)

The five callback installers (`install_hexrays_callback` and spellings)
store `(callback, ud)` in one slot and return 1. The stored callback is
invoked from the host `decompile` command and the `decompile()` export
through the MS x64 variadic call shape `cb(ud, event, ...)` (callee
`va_start`/`va_arg` after its two named parameters reads r8/r9/stack under
MSVC and MinGW x64) with real `hexrays_event_t` ids from `hexrays.hpp`:
13 `hxe_print_func` → `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` →
`(cfunc*)`, 109 `hxe_text_ready` → `(vdui_t*)` (fired in that order on
success, threading any replacement into the next), and 11 `hxe_interr` →
`(errcode)` on failure/no-lines (no HT_* failure event exists). The `cfunc`
is a real-layout IDA 9.5 `cfunc_t` shell from `shim_build_cfunc` (8 rotating
slots; per-line `sv`/ctree stubs; `mba` from `gen_microcode`); the
`vc_printer_t` and `vdui_t` helper arguments are fabricated fixed-size
buffers (the `vdui_t` carries the cfunc at offset 32 on x64). Callback
`cfunc->sv` edits (or any nonzero return) replace the host lines; otherwise
they echo back unchanged.

## Generated functions and the `generic` verb

The export surface is far too large to hand-write (1,787 exports — 290
local/direct bodies (hand-written, netnode table, til helpers, `callui`)
plus 1,497 generated explicit bodies: 1056 `shim_generic`, 72
`shim_generic_buf`, 369 `shim_mutate`; 0 `STUB_` macros; current census in
`ida_api_coverage.md`). `ida64.def` is generated from the
`__declspec(dllexport)` definitions in `shim.c`, so every name exists at
link/load time; `ida32.def` carries the same names with only the
`LIBRARY ida.exe` line changed, for the EA32 import library. Three tiers:

1. **Local/direct exports** — the verbs above, seeded lookups (`get_name`,
   `get_func`, segments, xrefs, `get_inf_*`), and a few documented
   approximations. These have typed signatures.
2. **Generated explicit bodies** — the former `STUB_*` macros were expanded
   into explicit definitions (`shim_generic`, `shim_generic_buf`,
   `shim_mutate`, plus local netnode/til table bodies; 0 `STUB_` macro uses
   remain). Generic bodies forward through `api generic` and fall back to
   documented defaults on families the host does not model; write-shaped
   bodies use `shim_mutate` (`api mutate`, recorded in `pending_mutations`,
   clear session-table semantics applied).
3. **Generated `generic` forwarding** — for exports that are neither
   local/direct nor computed, the generated function encodes the call as
   `api generic <name> <a1hex> <a2dec>` through the same synchronous
   round-trip and decodes the reply `ok <dec> [<string>]`: `<dec>` becomes
   the export's integer/EA result, and the optional string part serves
   name-like queries. Only two integer arguments travel (`a1` hex —
   EA or index; `a2` decimal — attr/operator), so pointer/buffer
   out-parameters, >2 arguments, and struct returns cannot be expressed
   this way; those stay hand-written or use the three-argument `shim_mutate`
   wire. In the EA32 build the generated bodies' arguments are `shim_ea_t`
   (32-bit), so a caller passing an EA > 2^32 in a register is truncated at
   that boundary; the value is widened to 64-bit only for the internal
   `shim_generic`/`shim_mutate` wire call.

Host side, `generic_reply` (in `wine.rs`) answers by funcname family over
the seeded session data, name lowercased:

- `set_*` / `add_*` / `del_*` → handled by `shim_mutate` / `api mutate`,
  which records requests in `pending_mutations` (the dedicated
  `set_name`/`set_cmt` verbs stay the recording paths for names/comments);
  `*netnode*` → `ok 0`.
- `is_*` → 1/0 from heads/containing segment/function/entry-prefix rules
  (`generic_is_value`).
- contains `seg` → `generic_seg_reply`: quantity/first/last/next/prev
  segment EA, or by containing segment (or by number for `*_by_num*` /
  `getnseg*` names) — start/base/end/perm/bitness/index attributes by
  suffix, segment name as the string part.
- contains `func` → `generic_func_reply`: quantity, containing/by-number
  function start/end/size/flags (`8` if present)/bitness, next/prev start,
  name as the string part; `a2` is read only here, for `get_func_attr`
  (0/1/6 = start/end/size as in the dedicated verb).
- contains `name`, or `print_*type*` → `ok 0 <name_for(a1)>` (exact symbol,
  else containing function's name, else empty).
- everything else → `ok 0` (522 of the 1128 generic-forwarded names match
  no branch and take this reply).

The string part is appended only when non-empty after single-lining and
trimming (`generic_ok`). The two sides must stay in lockstep: the funcname
families in `generic_reply` are the contract — a generated name outside
them still resolves and returns 0 (safe default), silently.

## Honest limits

- **Import resolution, not emulation.** "Exported" means the symbol exists
  and returns safe defaults or host-forwarded answers; only the
  hand-written/forwarded/seeded rows above and the generated `api
  generic`/`api mutate` forwarders have host-backed behaviour. No real IDB
  mutation, UI, debugger, type library, autoanalysis, or graph. Hex-Rays
  has real-layout microcode/cfunc shells (below), but no real optimisation
  levels, lvars, or ctree semantics.
- **Fabricated structs, reused statics.** `get_func`/`getseg` return one
  reused static each (EA64: `start_ea`@0, `end_ea`@8, `flags`/`perm`
  u32@16; EA32: `end_ea`@4, `flags`/`perm`@8, rest zeroed) — fields beyond
  those are wrong/zero and the pointer is overwritten by the next call.
  `decode_insn` fills only offsets 0/8/16/24 (ea/size/mnem*/ops*; in EA32
  size/reserved sit at 4/8 behind the 4-byte ea, mnemonic/operands stay at
  16/24) of the caller's buffer — not a real `insn_t`. `decompile`/
  `decompile_func` and SDK 9.x overloads return a real-layout IDA 9.5
  `cfunc_t` shell built by `shim_build_cfunc` (8 rotating slots; per-line
  `sv` strings and stub ctree items; `mba` from `gen_microcode`; EA32
  offsets differ as noted there). `get_hexdsp`/`get_hexdsp_ptr` return the
  `shim_hexdsp` dispatcher (16 SDK 9.5 `hexcall_t` codes wired:
  129/130/199/200/201/202/435/436/560/566/567/568/574/575/656/657; 199/200
  manage a stored filter slot, 201 returns 0, 202 returns `MERR_INSN` (-2),
  436 NULL headless, unknown codes NULL + `hexdsp-unknown` log), not a fake
  static table. `gen_microcode` builds real-layout
  `mba_t`/`mblock_t`/`minsn_t`/`mop_t` from host `api microcode` wire text
  (synthetic single `m_nop` fallback); microcode filters are never invoked
  because the microcode is host-fabricated. The `cfunc_t` layout matches
  IDA 9.5 offsets but its contents are synthetic; `tinfo_t`/`insn_t` and
  the callback `vdui_t`/`vc_printer_t` helper arguments are approximations/
  fabricated (the callback event ids and variadic call shape are verified).
- **Approximations are documented per-function in `shim.c`'s header**, e.g.
  operand type/value string parsing (and the divergent host verb codes),
  `get_flags` fallback, `get_item_size` fallback 4, `get_func_flags`
  returning the unverified marker `0x8`, 63-char truncations in
  `print_insn_mnem`/`print_operand`. `get_name`/`get_func_name`/`get_cmt`
  use classic `char*` signatures only — IDA 9 `qstring*` overloads are not
  covered, and buffers are assumed ≥64 bytes where noted.
- **Mutations are recorded on the host, with only clear semantics applied.**
  `patch_*`/`put_*`/`create_*` forward `api patch_bytes` (zero bytes for
  `create_*`; no real IDB item is created); `del_items` forwards
  `api del_items` (host removes session heads of the item containing `ea`);
  the 369 generated write-shaped bodies (`set_*`/`add_*`/`del_*` and kin,
  including `add_cref`/`add_dref`/`add_func`/`del_func`) call `shim_mutate`
  → `api mutate`. The host records every request in `pending_mutations`
  (drained by `take_mutations`) and applies clear rename/comment/
  func-segment-range/xref semantics to its session tables; many requests
  are recorded only without a state effect. Only renames/comments (dedicated
  verbs + mutate) and seeded segment/name renames change session state; the
  local `set_segment_name` renames the seeded segment entry only.
- **Snapshot seeding.** All answers derive from the `PluginContext`
  snapshot taken at `init`; later host-side changes are invisible to the
  running plugin except through new `api` replies.
- **Plugmod detection is a heuristic.** On `UNKNOWN` the shim falls back to
  legacy `run`/`term` (leaking the plugmod object on failed `term`); a
  misdetected ABI would call the wrong slot. Itanium slot indices assume
  the standard `plugmod_t` vtable shape (dtors then `run` at [2]).
- **Protocol constraints.** Single-line texts (`\n` flattened host-side),
  8192-byte reply lines, and only `decompile_text` and `microcode` are
  multi-line. Unknown verbs answer bare `ok`; a host `error` line would be
  misread as payload by most shim callers.
- **EA32 variant, but no true i386 plugins.** Both shims are x64 PEs
  (`ida64.exe` EA64, `ida.exe` EA32 with `ea_t` = `uint32_t`, IDA <= 8.4
  style); since IDA 7.0 both host images are x64, and the shim reads the
  64-bit SDK `plugin_t` in both. True i386 (PE32) plugins for IDA <= 6.95
  are **not** supported. With the EA32 shim selected, the host warns (init
  log) when the database reaches >= 4 GiB (db max past 2^32 or any segment
  start/end at or past it): exported EA arguments/returns narrow to 32 bits
  and values >= 2^32 are truncated in the shim, even though seeding and the
  shim's internal tables stay 64-bit. The same narrowing applies to the
  generated bodies' EA arguments (see "Generated functions" above).
  Generated bodies' generic signatures rely on the MS x64 ABI
  argument-passing rules and are not typed ABI matches (the local/direct
  exports are typed).
- **`get_screen_ea` vs `jumpto`.** `get_screen_ea()` returns the seeded
  cursor; a `jumpto` target is stored host-side (`session.cursor_ea`) but
  is not fed back into the shim's answer.
