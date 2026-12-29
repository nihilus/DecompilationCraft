# IDA / Hex-Rays plugin compatibility

DecompilationCraft mirrors HexCraft's X-Tension Wine bridge
(`tools/wine-xwf-shim` there, `tools/wine-ida-shim` here) for native
Windows IDA plugin DLLs.

## Layers

| Layer | Where | What |
|---|---|---|
| Rust plugins | `src/plugins/mod.rs` | Traits mirroring IDA `plugin_t` lifecycle (`init`/`run`/`term`, `wanted_name`, flags) and the Hex-Rays plugin shape (`agree()` + decompile hook returning `Continue`/`Modified`/`Skip`). |
| Native plugins | `src/plugins/native.rs`, `plugins/examples/sample_plugin.rs` | `.so`/`.dll` over a small C ABI: exports `decompilationcraft_plugin_entry` returning a `DcPlugin` vtable `{name, version, agree(path, arch), run(), decompile(func, buf, cap), term()}`. `decompile` receives the function's plain-text pseudocode in the buffer and may rewrite it in place. |
| Manifests | `src/plugins/mod.rs` (`*.dcplugin`) | `name=`, `version=`, `kind=native|builtin`, `entry=`, `enabled=` discovered from a plugins directory. See `plugins/sample.dcplugin`. |
| Wine IDA plugins | `src/plugins/wine.rs`, `tools/wine-ida-shim/` | Real IDA plugin DLLs hosted by a Windows shim spawned directly on Windows or under Wine on Linux/macOS. |

## Wine shim

IDA plugin DLLs import their API (`msg`, `get_name`, ...) from the IDA
host image, so the shim binary is named after that host image —
**`ida64.exe`** for EA64 plugins, **`ida.exe`** for EA32 ones: when it
loads a plugin DLL, the Windows loader binds those imports to the
shim's own exports. Both variants are x86-64 PE executables built from
the same `shim.c` (since IDA 7.0 both host images are x64 PEs; only
the `ea_t` width differs — `shim_ea_t` is `unsigned long long` in EA64
and `uint32_t` in the EA32 build, `-DSHIM_EA32=1`, matching IDA <= 8.4
`ida.exe` plugins). The host selects the variant from the plugin's
import DLL name (first `ida.exe`/`ida64.exe` import descriptor,
case-insensitive; byte-search fallback, then EA64 default). True i386
(PE32) plugins for IDA <= 6.95 are **not** supported. The shim then
reads the 64-bit IDA `plugin_t` (same layout in both variants)
(`flags@0, comment@8, help@16, wanted_name@24, version@32,
init@40, term@48, run@56`) returned by `PLUGIN_ENTRY` and drives the
lifecycle over a line protocol on stdin/stdout (`ready`, seed lines,
`init`, `run`, `decompile`, `term` - see `src/plugins/wine.rs` and
"Seed protocol" below). Modern C++ plugmod plugins are supported:
when `init` returns a pointer-sized value above `0x10000` the shim
treats it as a `plugmod_t` object, detects the Itanium vs MSVC
vtable ABI, and dispatches its virtual `run()` and deleting
destructor directly (the legacy `plugin_t` run/term slots are then
ignored, as in IDA); `NULL`/`2` (`PLUGIN_KEEP`) keeps the legacy
slots and `-1`/`0xffffffff` means unload. Unknown ABI or an
unreadable/non-executable slot logs and falls back to the legacy
pointers (see Honest limits).

Build it (MinGW-w64):

```sh
sh tools/wine-ida-shim/build.sh
# produces build/ida64.exe + build/libida64.a (EA64, ida64.def) and
# build/ida.exe + build/libida32.a (EA32, ida32.def), plus the sample plugin.
# or manually:
x86_64-w64-mingw32-gcc -O2 -o tools/wine-ida-shim/build/ida64.exe tools/wine-ida-shim/shim.c
x86_64-w64-mingw32-gcc -O2 -DSHIM_EA32=1 -o tools/wine-ida-shim/build/ida.exe tools/wine-ida-shim/shim.c
```

Load a plugin:

```sh
decompilation-craft --load-plugin path/to/plugin.dll   # Wine on Linux/macOS
# GUI: Plugins > Load IDA plugin DLL via Wine shim...
```

`--load-plugin` dispatches on file type (`load_plugin_dispatch` in
`src/main.rs`): a PE image (`MZ` header with the `PE\0\0` signature) goes
through the Wine shim (`PluginHost::load_wine`), and anything else goes to
the native loader (`load_native`). The same flag therefore takes a Windows
plugin DLL to the shim and a native `.so` to the native loader.

Point the host at a shim elsewhere with `DECOMPILATIONCRAFT_IDA_SHIM`:
an existing override wins over import-based variant selection, and its
width follows the override's file name (`ida.exe` = EA32, otherwise
EA64).
The sample plugin in `tools/wine-ida-shim/sample_ida_plugin.c` uses
`msg()` and `get_name()` (the shim seeds a name table from the host
database before calling `init`), which is enough to prove the imports,
lifecycle and log forwarding end to end under Wine; it exercises only
two of the exported surface below.

### Exported IDA API surface

`shim.c` exports **1787 names** in total: ~290 local/direct
`__declspec(dllexport)` definitions (protocol-backed, seeded-state, local
helpers, netnode table, til registry, plus the `callui` variable and the 12
plugin-linkage gap fills) plus 1497 generated forwarding bodies (1056
`shim_generic`, 72 `shim_generic_buf`, 369 `shim_mutate`; totals in
`tools/wine-ida-shim/ida_api_coverage.md` and `docs/IDA_API.md`). Raw greps of
`shim.c` at this snapshot (md5
`86ff6d78292ef94535fe6135dfb793e2`, 15345 lines) count 1790 dllexport lines
(1787 definitions + 3 prototypes) and **0 `STUB_` lines** (verified by grep;
the former `STUB_*` macros were expanded into explicit bodies; no macro
definitions remain). `ida64.def` (**1787 names** in the `EXPORTS` list),
the dlltool import library built from it (`build/libida64.a`,
**1787 `T` symbols** by `nm`) and the built
`tools/wine-ida-shim/build/ida64.exe` (1787 def names; 1789 export-table/EAT
entries incl. the 2 MSVC-mangled `decompile` aliases from `msvc_decompile.def`)
all expose the same set, so a plugin linked against `build/libida64.a` can
reference any exported name at link time and the loader binds it at run time.
The EA32 variant advertises the identical set: `ida32.def` differs
from `ida64.def` only in its `LIBRARY ida.exe` line (1787 names),
`build/libida32.a` carries 1787 `T` symbols by `nm`, and the built
`build/ida.exe` is the same `shim.c` compiled with `-DSHIM_EA32=1`.
The names cover the common public C-linkage surface across
IDA 7.x/8.x/9.x headers (old and new spellings where common); MinGW x64
uses the MS x64 ABI with no cdecl name decoration, so exported symbol
names match plugin imports directly. One of the 290 local/direct exports is
the shim-specific `decompilationcraft_get_name` alias of `get_name`.

No generated trivial stub bodies remain; the remaining safe-default local
directs are the three headless graph viewer creators
(`create_graph_viewer`/`new_graph_viewer`/`viewer_get_gli`, returning NULL)
plus local approximations/helpers. The 1128 generated generic bodies (1056
`shim_generic` scalar + 72 `shim_generic_buf` buffer-first) forward
`api generic <name> <a1> <a2>` to the host and return its decimal/string
answer, falling back to the body's documented default on a host miss or bare
`ok`; 522 of the 1128 names match no host `generic_reply` family and receive
bare `ok 0` (verified against `wine.rs`). The 369 generated write-shaped
bodies (`shim_mutate`) forward `api mutate <name> <a1> <a2> <a3> [<text>]`:
the host records every request in `pending_mutations` (drained by
`take_mutations`) and applies clear rename/comment/func-segment-range/xref
semantics; many are recorded only without a state effect. `netnode_*` and
the til/str2ea helpers compute over shim-local tables. Beyond those, only
the hand-written exports have seeded or host-forwarded behaviour; coverage is
name/symbol coverage, not behavioural coverage (per-area detail in
`ida_api_coverage.md`). The table below lists the principal hand-written
groups, not every one of the ~290 local/direct names.

| Group | Exports | Answered from |
|---|---|---|
| Logging/local (6) | `msg`, `warning`, `info`, `qprintf`, `qsnprintf`, `qstrncpy` | Local. The first four format their varargs and emit one `log <text>` line to the host (same tag for all; `qprintf` returns 0); `qsnprintf`/`qstrncpy` are plain bounded, NUL-terminating formatting/copy helpers. |
| Database info (6) | `get_inf_is_64bit`, `get_inf_is_be`, `get_inf_min_ea`, `get_inf_max_ea`, `get_inf_start_ip`, `get_inf_attr` | The `dbinfo` seed only (see below). `get_inf_attr` maps a few `INF_*` ids onto it; everything else returns 0. |
| Names/functions/segments (seeded core, plus helpers) | `get_name`, `get_func_name`, `get_func`, `getseg`, `get_segm_name` (+ `decompilationcraft_get_name` alias), plus `get_nlist_*`, `get_name_ea*`, `get_ea_name`/`get_global_name` (buffer-style `get_name` aliases), `get_segm_by_name`, `get_segment_name`, `get_bitness`, seeded func lookups (`get_func_start`, `get_next/prev_func_ea`, `get_func_ea_by_num`, `calc_func_size*`, `is_function_entry`, `getn_fchunk`, ...) and seeded segment lookups (`get_first/last/next/prev_segment_ea`, `get_segment_base/ea*`) | Seeded `names`/`func`/`seg` tables. `get_func`/`getseg`/`getn_fchunk` return fabricated structs (see Honest limits); `get_func_flags` returns an unverified `0x8` "seeded func" marker. `set_segment_name` renames a seeded segment locally and returns 1 on success. |
| Bytes, host-forwarded (5 core, plus width aliases) | `get_bytes`, `get_byte`, `get_word`, `get_dword`, `get_qword`, plus `get_db_*`/`get_full_*`/`get_wide_*`/`get_16bit`/`get_32bit`/`get_64bit`/`get_octet` and `get_original_*` aliases, `get_data_elsize` | Synchronous `api get_bytes` round-trip during plugin execution (see below); width aliases decode from the fetched bytes (`get_wide_*` always little-endian, unlike `get_word`/`get_dword`/`get_qword` which honour the seeded endianness). The `get_original_*` aliases read current bytes (there is no pristine layer) and `get_data_elsize` forwards `get_item_size`. |
| Xrefs (8) | `get_first_cref_from`, `get_next_cref_from`, `get_first_cref_to`, `get_next_cref_to`, `get_first_dref_from`, `get_next_dref_from`, `get_first_dref_to`, `get_next_dref_to` | Seeded `xref` table: `type != 0` is a cref, `type == 0` a dref; first/next walk that snapshot (`BADADDR` when exhausted). |
| Comments/UI, host-forwarded (3) | `get_cmt`, `ask_yn`, `ask_str` | Synchronous `api` round-trips (see below). |
| Write-back, host-forwarded (4) | `set_name`, `set_name_ex`, `set_func_name`, `set_cmt` | Synchronous `api set_name` / `api set_cmt` round-trips; the host records them as pending renames/comments to drain. On `ok`, `set_name` also records the name in the local seeded table so a later `get_name` sees it. `set_name_ex`/`set_func_name` delegate to `set_name`; flags are ignored and the `set_cmt` repeat digit is forwarded. `append_cmt` is now a generated `shim_mutate` body (`api mutate`, host appends the comment). |
| Hex-Rays/item/insn (hand-written) | `init_hexrays_plugin`, `term_hexrays_plugin`, `get_hexdsp_ptr`, `decompile`, `decompile_func`, `install_hexrays_callback`, `install_decompile_callback`, `register_decompile_callback`, `add_decompiler_callback`, `hook_decompiler_callback`, `remove_hexrays_callback`, `get_item_size`, `print_insn_mnem`, `decode_insn`, `print_operand`, `get_operand_type`, `get_operand_value`, `next_head`, `prev_head`, `find_bytes` | `decompile`/`decompile_func` and the SDK 9.x overloads forward `api decompile_text` and return a real-layout IDA 9.5 `cfunc_t` shell built by `shim_build_cfunc` (8 rotating slots, per-line `sv`/ctree stubs, `mba` from `gen_microcode`); `gen_microcode` builds real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` from host `api microcode` wire text (synthetic `m_nop` fallback). `get_item_size` forwards `api insn_len` (fallback 4); `print_insn_mnem`/`decode_insn` forward `api insn_text`; `print_operand` copies operand n from that text (trimmed, <=63 chars); `get_operand_type`/`get_operand_value` parse it shim-side (approximate types/values, no new host verb); `next_head`/`prev_head` forward the host head table; `find_bytes` forwards `api search_bytes` (`find_binary`/`search_binary` forward `api search_bytes_mask`). `init_hexrays_plugin` returns 1 and `term_hexrays_plugin` 0 so Hex-Rays plugins activate; `get_hexdsp`/`get_hexdsp_ptr` return the `shim_hexdsp` dispatcher with 16 SDK 9.5 `hexcall_t` codes wired (129/130/199/200/201/202/435/436/560/566/567/568/574/575/656/657; 436 NULL headless, 201 returns 0, 202 returns `MERR_INSN`, unknown codes NULL + `hexdsp-unknown` log), not a fake static table. The five callback installers store into a single slot, invoked from the host `decompile` command and the `decompile()` export via the verified variadic `hxe_print_func`=13/`hxe_func_printed`=14/`hxe_text_ready`=109 (or `hxe_interr`=11 on failure) sequence (see Honest limits); `remove_hexrays_callback` clears the slot iff the callback matches. |
| Additional hand-written helpers (rest of the ~290 local/direct) | `is_loaded`, `is_*`/`has_*` predicates, `get_flags`/`get_full_flags`, `get_item_end`/`get_item_head`, `get_func_cmt`/`get_func_cmt_ea` (via `get_cmt`), `next_addr`/`prev_addr`, `get_screen_ea`, `patch_*`/`put_*`/`create_*`/`del_items` | `get_flags`/`get_full_flags` forward `api get_flags` (fallback: known-insn `2048` else 0); `is_code`/`is_data` derive from it (approximations). Other local seeded/minimal helpers (e.g. `get_screen_ea` from the `cursor` seed; `is_loaded` from seeded segments); the `patch_*`/`put_*`/`create_*` names are hand-written `dllexport` forwarders of `api patch_bytes` (1 on host `ok` else 0; `create_*` sends zero bytes and no real IDB item is created), `del_items` forwards `api del_items`, `get_item_end`/`get_item_head` are composite host head walks, and `next_addr`/`prev_addr` forward `next_head`/`prev_head`. All counted in the ~290 local/direct rather than the 1497 generated bodies. See `ida_api_coverage.md` for per-name status. |
| Generated bodies (1497): generic forwarders (1128: 1056 `shim_generic` + 72 `shim_generic_buf`) + mutate forwarders (369 `shim_mutate`) | All remaining exported names: items/flags mutation, navigation/UI, loader/IDB, IDP/disassembly, type info, autoanalysis, Hex-Rays objects, debugger, fixups/frames/entries/netnodes, search, and misc/IDC helpers | Generic bodies forward `api generic` via `shim_generic`/`shim_generic_buf`, with the documented default on a host miss; 522 of the 1128 names match no host family and get bare `ok 0`. Mutate bodies (`set_*`/`add_*`/`del_*` and kin, inclusive of `add_cref`/`add_dref` and `_ex` spellings) forward `api mutate`: the host records every request in `pending_mutations`, applies clear rename/comment/func-segment-range/xref semantics, and many are recorded only. `netnode_*`/til/str2ea local helpers compute over shim-local tables. No generated trivial stub bodies remain (0 `STUB_`). |

### Seed protocol

Host -> shim lines the shim parses in its command loop, normally sent
after `ready` and before `init`. They are a snapshot: nothing re-reads
the host database live, and the tables do not refresh while the plugin
runs (the one exception is a successful `set_name`, which records the
new name in the local name table). `cursor`/`dbinfo`/`seg`/`xref`/`func`
get no acknowledgement; `names` is answered with `names-ok <n>`.

- `cursor <ea hex>` (or `BADADDR`) - backs `get_screen_ea`, which
  returns it verbatim and `BADADDR` when no cursor was seeded.
- `dbinfo <is64> <isbe> <min_ea hex> <max_ea hex> <entry_ea hex>` -
  backs every `get_inf_*` export.
- `seg <start hex> <end hex> <perm dec> <name>` - backs `getseg` and
  `get_segm_name` (the latter looks a segment up by the u64 at
  `seg+0`, its `start_ea`).
- `func <start hex> <end hex> <name>` - backs `get_func_name`
  (containing range, returns 1/0) and `get_func`.
- `xref <from hex> <to hex> <type dec>` - backs the eight xref walks.
- `names <n>` followed by `n` lines `<addr hex> <name>` - backs
  `get_name` (exact-address match, returns bytes copied).

### Synchronous forwarding (`api ...`)

While the shim is inside a plugin `init`/`run`/`term` call, the
host-forwarded exports do not return immediately: the shim writes one
`api ...` line on stdout, flushes, and blocks reading a single reply
line (8192-byte cap) from stdin. The host must service these lines as
they arrive, before the pending `init-result`/`ran`/`termed` reply.
A reply is `ok <payload>` or bare `ok`; the shim strips that prefix
and treats any other line - including host error text - as the
payload itself.

- `api get_bytes <ea hex> <size dec>` -> `ok <hex>`; hex pairs are
  decoded (non-hex ignored) up to `<size>` bytes. `get_byte` /
  `get_word` / `get_dword` / `get_qword` fetch 1/2/4/8 bytes through
  the same path and assemble little-endian unless the `dbinfo` seed
  says big-endian; a short read returns 0.
- `api get_cmt <ea hex>` -> `ok <comment>`; the `rpt` argument is not
  forwarded.
- `api ask_yn <defanswer dec>` -> `ok 1`/`ok 0`; the question text is
  not forwarded, and anything but `1`/`0` (or no reply) yields the
  default answer.
- `api ask_str` -> `ok <text>` copied into the caller's buffer; the
  prompt is not forwarded. Returns 1 if a reply line was read, else 0.
- `api set_name <ea hex> <name...>` -> bare `ok`; the host records a
  pending rename for draining. `set_name`/`set_name_ex` return 1 only
  on an `ok` reply (and then record locally); the `flags` argument is
  ignored. `set_func_name(ea, name)` delegates with flags 0.
- `api set_cmt <ea hex> <repeat dec> <text...>` -> bare `ok`; the host
  records a pending comment for draining (it drops the repeat token).
  `set_cmt` returns 1 iff the reply is `ok`.
- `api insn_len <ea hex>` -> `ok <len dec>`; backs `get_item_size`
  (fallback 4 on no/bad reply) and the size `decode_insn` returns.
- `api next_head <ea hex> 1` / `api prev_head <ea hex> 1` -> `ok <ea
  hex>` or `ok BADADDR`; the trailing `1` is a fixed shim argument and
  the SDK's second (max/min ea) argument is ignored.
- `api insn_text <ea hex>` -> `ok <mnemonic>\t<operands>`; backs
  `print_insn_mnem` (copies at most 63 chars + NUL, so the caller's
  buffer is assumed to be at least 64 bytes) and `decode_insn`, which
  stashes the text for a following `print_insn_mnem` on the same ea
  and fills only offsets 0/8/12/16/24 of the caller's buffer
  (ea, size, reserved 0, mnemonic pointer, operands pointer into the
  static stash - not a real `insn_t` ABI).
- `get_operand_type(ea, n)` / `get_operand_value(ea, n)` and
  `print_operand(buf, ea, n)` add no new host verb: they parse the
  stashed `insn_text` operand string shim-side (comma-split at
  bracket depth 0; `print_operand` copies operand n trimmed to at
  most 63 chars + NUL and returns the copied length). Types are
  documented approximations (0 void, 1 register, 2 memory `[...]`, 4
  displacement-ish, 5 immediate, 7 near/label target); values extract
  a `0x`/decimal/label-trailing-hex number and yield 0 for register
  operands. `get_func_cmt`/`get_func_cmt_ea` are guarded buffer-style
  forwards through `get_cmt` (hence through `api get_cmt`).
- `api get_flags <ea hex>` -> `ok <dec>`; on any non-`ok`/unparseable
  reply `get_flags` falls back to insn-text success (2048 if the
  instruction is known, else 0). `is_code` tests bit 2048;
  `is_data` is `!is_code && get_item_size(ea) > 0`, which with the
  fallback-4 item size makes it effectively `!is_code` locally.
- `api search_bytes <ea hex> <hexbytes>` -> `ok <addr hex|BADADDR>`;
  backs `find_bytes(ea, pat, len)`.
- `api search_bytes_mask <origin hex> <hexbytes> <maskhex> <start hex> <end hex>`
  -> `ok <addr hex|BADADDR>`; backs `find_binary`/`search_binary`, which
  parse the IDA text pattern shim-side (radix 16/2, nibble wildcards,
  SEARCH_UP direction).
- `api generic <name> <a1 hex> <a2 dec>` -> `ok <dec> [<string>]`;
  backs the 1128 generated generic bodies (1056 scalar `shim_generic` +
  72 buffer-first `shim_generic_buf`). On a host miss/bare `ok`/unparseable
  reply each body falls back to its documented default; 522 of the 1128
  names match no host `generic_reply` family and receive bare `ok 0`.
- `api mutate <name> <a1 hex> <a2 dec> <a3 hex> [<text>]` -> `ok <dec> [<string>]`;
  backs the 369 generated write-shaped `shim_mutate` bodies (`set_*`/`add_*`/
  `del_*` and kin, including `add_cref`/`add_dref`). The host records every
  request in `pending_mutations` (drained by `take_mutations`) and applies
  clear rename/comment/func-segment-range/xref semantics; many are recorded
  only without state effect. Verdict drives return, documented default on miss.
- `api patch_bytes <ea hex> <hexbytes>` -> bare `ok`; backs `patch_*`/`put_*`
  (values encoded in seeded `db_isbe` order) and `create_*` (zero bytes;
  `create_insn` zeroes `get_item_size(ea)` bytes). Returns 1 on `ok` else 0;
  the host applies the bytes to its snapshot, no real IDB item is created.
  `del_items` forwards `api del_items <ea hex> <flags dec>` (host removes the
  session heads of the containing item; `n` ignored; 1 on `ok` other than
  `ok 0`).
- `api decompile_text <ea hex>` is a multi-line exception to the
  single-reply-line rule: the host answers `ok <nlines>` followed by
  that many raw pseudocode lines, which the shim reads directly from
  stdin. `decompile`/`decompile_func` (and the SDK 9.x overloads) build a
  real-layout IDA 9.5 `cfunc_t` shell (`shim_build_cfunc`: 8 rotating slots,
  per-line `sv`/ctree stubs, `mba` from `gen_microcode`) on success, `NULL`
  on any failure.
- `api microcode <ea hex>` is the other multi-line exception: host answers
  `ok <nlines> [<func_ea_hex>]` plus `BLOCK`/`INSN` wire lines; builds
  real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` in `gen_microcode`
  (synthetic single `m_nop` block fallback when the host supplies no microcode for `ea` or parsing fails).

On EOF/no reply: bytes/word/etc. and `get_cmt` answer empty/0,
`ask_yn` answers its default, `ask_str` returns 0, `set_name`/`set_cmt`
return 0, `get_item_size` answers 4, `next_head`/`prev_head` answer
`BADADDR`, `print_insn_mnem` answers empty/0, `decompile` answers
`NULL`, `get_flags` falls back to the insn-text test above and
`find_bytes` answers `BADADDR`.

## Honest limits (v1)

- `plugin_t` lifecycle (`init`/`run`/`term`, metadata, `msg`-style
  logging) and the hand-written exported surface above work as far as
  they go. A plugin importing a name outside the 1787 exported names
  still fails to load; a plugin importing a generated generic body gets the
  host answer for `api generic` (or its documented default / bare `ok 0` on a
  miss), a generated mutate body gets the `api mutate` verdict (recorded in
  `pending_mutations`, clear semantics applied to the session tables), and
  local safe-default directs (e.g. graph viewers return NULL) give placeholder
  answers. Several hand-written exports below answer with approximations, not
  live data.
- C++ plugmod support is heuristic dispatch, not a typed ABI: the
  Itanium/MSVC choice is inferred from vtable-adjacent signatures
  after readability/executability checks. On any doubt the shim logs,
  falls back to the legacy `run`/`term` pointers for `run`, and for
  `term` leaks the plugmod object before falling back - a plugmod
  whose ABI is misdetected will not be called correctly.
- Hex-Rays decompile callbacks **are** invoked with the verified
  variadic event convention. The five callback-registration spellings
  take `(void *callback, void *user_data)`, keep them in a single static
  slot (a second registration overwrites the first) and return 1;
  `remove_hexrays_callback` clears the slot iff the callback matches.
  The stored callback is invoked from the host `decompile` command and
  the `decompile()` export, before host lines are echoed/returned, through
  the MS x64 variadic shape `cb(ud, event, ...)` (callee `va_start`/
  `va_arg` after `(ud, event)` reads r8/r9/stack under MSVC and MinGW x64)
  with real `hexrays_event_t` ids from `hexrays.hpp`: 13 `hxe_print_func`
  with `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` with `(cfunc*)`,
  109 `hxe_text_ready` with `(vdui_t*)` (fired in that order on success,
  threading each replacement into the next), and 11 `hxe_interr` with
  `(errcode)` on failure/no-lines (no HT_* failure event exists). `cfunc`
  is a real-layout IDA 9.5 `cfunc_t` shell (`shim_build_cfunc`: entry_ea/
  mba/body/sv/... at verified SDK offsets; 8 rotating slots; per-line `sv`
  strings and stub ctree items; `mba` from `gen_microcode`); the
  `vc_printer_t` and `vdui_t` helper arguments are fabricated fixed-size
  structs (`vdui_t` exposes the cfunc at offset 32 on x64). The host lines
  are replaced iff the callback returns non-zero or its `cfunc->sv` lines
  differ from the input text (read back boundedly; a callback relying on
  real ctree/lvars contents will not find them populated). Separately, the
  plugin-callable `decompile(ea)` / `decompile_func(ea)` and SDK 9.x
  overloads forward `api decompile_text` (see above) and return the same
  real-layout `cfunc_t` shell (or `NULL` on failure). The Rust/native
  plugin hooks remain the supported way to rewrite pseudocode in the host
  itself.
- `get_func()`/`getseg()` return one reused static fabricated struct
  each: EA64 `func_t` `start_ea@0, end_ea@8, flags@16` (0) and
  `segment_t` `start_ea@0, end_ea@8, perm@16` (EA32: `end_ea@4`,
  `flags`/`perm@8`), everything past that zeroed (232 spare bytes).
  The real layouts are larger, fields
  beyond those three are wrong/zero, and the pointer is overwritten
  by the next `get_func()`/`getseg()` call - a plugin cannot hold
  two of either at once.
- `get_inf_attr(id)` approximations (ids verified against the
  Hex-Rays docs/`inftag_t` mirror in the `shim.c` comment, but only
  the seeded fields are answered): `INF_LFLAGS` (3) always sets
  `LFLG_PC_FLAT`, plus `LFLG_64BIT`/`LFLG_MSF` from the `dbinfo`
  seed; `INF_START_IP` (15)/`INF_START_EA` (16) return the entry ea;
  `INF_MIN_EA` (19)/`INF_OMIN_EA` (21)/`INF_IMAGEBASE` (93) return
  `min_ea` and `INF_MAX_EA` (20)/`INF_OMAX_EA` (22) return `max_ea`.
  Every other id - including `INF_VERSION` (0), `INF_PROCNAME` (1),
  `INF_GENFLAGS` (2), `INF_BASEADDR` (12) and `INF_MAIN` (18) -
  returns 0.
- The name/comment getters use the classic `char *` signatures;
  IDA 9 `qstring *` overloads of `get_name`/`get_func_name`/
  `get_cmt` are not covered. `next_head`/`prev_head` forward to the
  host's seeded head table but ignore the SDK's second (max/min ea)
  argument; `get_item_size` forwards `insn_len` with a hard-coded
  fallback of 4; `print_insn_mnem` copies at most 63 chars (buffer
  assumed >= 64 bytes) from a single-entry static stash that
  `decode_insn` also overwrites, and `decode_insn` fills only the
  first 32 bytes at the offsets listed above - none of that is a
  real `insn_t` ABI, so plugins sizing/decoding instructions through
  operand fields beyond mnem/ops will misbehave.
  `get_operand_type`/`get_operand_value` are string-parse
  approximations over that same stash (register operands value 0, no
  register numbering invented), and `get_func_flags` returns `0x8`
  as an unverified "seeded func" marker, not a verified SDK flag bit.
  `ask_yn`/`ask_str` prompts and `get_cmt`'s `rpt` flag never reach
  the host (see forwarding above); `set_name`'s flags are likewise
  dropped.
- EA32 (`ida.exe`) plugins are supported as x86-64 PEs with 32-bit
  `ea_t` (IDA <= 8.4 style; both host images have been x64 since IDA
  7.0), selected by the plugin's `ida.exe` import name or via the
  `DECOMPILATIONCRAFT_IDA_SHIM` override. True i386 (PE32) plugins for
  IDA <= 6.95 are **not** supported. With the EA32 shim the host warns
  (init log) when the database reaches >= 4 GiB, since exported EA
  arguments/returns then truncate at 2^32 in the shim (seeding/internal
  tables stay 64-bit); the generated bodies' EA arguments narrow the
  same way (widened only for the internal `api generic` wire call).
