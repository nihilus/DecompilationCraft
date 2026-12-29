# IDA API coverage (Wine shim)

Scope: `tools/wine-ida-shim/shim.c` exports for the `ida64.exe` (EA64) and
`ida.exe` (EA32) Wine shims used by DecompilationCraft to load native
Windows IDA plugin DLLs.  Both variants are
built from the same `shim.c` as x86-64 PEs and export the identical name set;
only the `ea_t` width differs (`shim_ea_t` = `unsigned long long` vs
`uint32_t` under `-DSHIM_EA32=1`, IDA <= 8.4 `ida.exe` style).  The goal is
**import resolution / safe loading** for real IDA plugins, not a semantic
IDA emulator.  (True i386 PE32 plugins for IDA <= 6.95 are not supported by
either variant.)

## Summary

- **Total exports (`shim.c`):** 1787 exported names (audited 2027-01-01
  against `shim.c` md5 `86ff6d78292ef94535fe6135dfb793e2`, 15345 lines).
  `grep -c dllexport shim.c` = 1790 lines: the 1787 definitions plus 3
  prototype lines (`gen_microcode` and the two
  `shim_decompile_sdk9_*` declarations carrying the `_Z9decompile...`
  `__asm__` labels); the definition set includes the `callui`
  function-pointer variable, which the old regex missed. **0 `STUB_`
  lines** (the former `STUB_*` macros were expanded into explicit
  bodies; no macro definitions remain) and 18 `api_roundtrip` lines
  (1 definition + 17 call sites). Current body shapes (brace-scanned
  over the 1787 definitions): 1056 call `shim_generic(`, 72 call
  `shim_generic_buf(`, 369 call `shim_mutate(`, and 290 are
  local/direct (hand-written, netnode table, helpers, plus `callui`);
  0 generated trivial stub bodies.
- **Historical snapshot (13441 lines, md5
  `6305b711633f71a62724b1af02788ca5`; superseded):** status totals
  Implemented 57, Forwarded 1603, Seeded 62, Stub 5 — these sum to
  1727, not 1787 (a pre-existing inconsistency in the old snapshot
  tables); generated-body kinds 1094 `shim_generic` scalar + 72
  `shim_generic_buf` + 366 `shim_mutate` + 23 `netnode_*` + 8 manual
  netnode/til/str2ea completions = 1563. That "164 hand-written +
  1563 generated" split is obsolete; do not use it for current counts.
  In the current source the only remaining safe-default local directs
  are the three headless graph viewer creators
  (`create_graph_viewer`/`new_graph_viewer`/`viewer_get_gli`, returning
  NULL); `next_addr`/`prev_addr` now forward `api next_head`/
  `prev_head` head walks. Generated bodies forward via `api generic`
  or `api mutate` (369 write-shaped bodies; host records every request
  in `pending_mutations` and applies clear semantics) or compute from
  seeded state/local tables; bare defaults remain only as host-miss
  fallbacks after a real round-trip. Per-name/per-group detail:
  `../../docs/IDA_API.md`.
- **`ida64.def` / `build/libida64.a` / `build/ida64.exe`:** all 1787 names
  (`ida64.def` = 1789 lines incl. the 2 header lines, md5
  `dcf420c17ce52ffbc05f662285762dd7`; `nm build/libida64.a` `T` count
  = 1787; the built `ida64.exe` export table holds 1789 entries
  (0x6fd): the 1787 def names plus the 2 MSVC-mangled `decompile`
  aliases from `msvc_decompile.def`, whose RVAs equal the Itanium
  `_Z9decompile...` exports), so a plugin can reference any exported
  name at link time and the loader binds it at run time. See
  "Regenerating `ida64.def`" below.
  The EA32 counterparts advertise the identical set: `ida32.def`
  (1787 names; only its `LIBRARY ida.exe` line differs from
  `ida64.def`), `build/libida32.a` (1787 `T` symbols by `nm`) and
  `build/ida.exe`.
- **Build:** `sh build.sh` succeeds with MinGW-w64 (`x86_64-w64-mingw32-gcc`) and
  produces `build/ida64.exe`, `build/libida64.a`, `build/ida.exe`,
  `build/libida32.a`, `build/sample_ida_plugin.dll`.

The 1787 names cover the common public C-linkage surface across IDA 7.x/8.x/9.x
headers (names vary by SDK version; this shim exports both old and new spellings
where common).  MinGW x64 uses the MS x64 ABI (no cdecl name decoration), so
exported symbol names match plugin imports directly.

## How stubs behave

No generated trivial stub bodies remain (see Summary): the three
headless graph viewer creators `create_graph_viewer`/`new_graph_viewer`/
`viewer_get_gli` return NULL by design (parallel graph work owns them;
no fabricated viewer handle is returned). `next_addr`/`prev_addr` now
forward the host head walks (`api next_head`/`prev_head`). Every other
export either forwards to the host (`api generic`/`api mutate`), answers
from seeded shim state, or mutates documented in-memory shim state.

Forwarded bodies call `shim_generic`/`shim_generic_buf`
(`api generic <name> <a1> <a2>`) for queries and `shim_mutate`
(`api mutate <name> <a1> <a2> <a3> [<text>]`) for write-shaped names
(`set_*`/`add_*`/`del_*` and kin): the host records every mutation
(`pending_mutations`, drained by `take_mutations`) and applies
rename/comment/func/seg-range/xref semantics where clear. The host's
decimal answer drives the return; the body's former trivial default
(`0`/`NULL`/`BADADDR`/`1`) remains only as the host-miss fallback
after a real round-trip (no reply, bare/non-ok reply, no decimal).
Typeinf/til getters and `serialize_tinfo`/`tinfo_t_serialize` compute
from the shim til registry and seeded names; `netnode_start/end/
index/valobj/new` compute from the shim netnode table.

This is a link/loader compatibility layer.  A stubbed function means "symbol
resolves and returns a harmless default", not "IDA behavior is implemented";
a forwarded function means "the host answered, or the documented
default came back after the round-trip".

## Categories and status

| Header / area | Representative names | Status | Notes |
|---|---|---|---|
| Logging / UI printf | `msg`, `warning`, `info`, `qprintf`, `qsnprintf`, `qstrncpy` | Implemented (local) | Formats to shim log/stdout; no real IDA UI. |
| Byte access | `get_bytes`, `get_byte`, `get_word`, `get_dword`, `get_qword`, `get_db_byte/word/dword/qword`, `get_full_*`, `get_wide_*`, `get_16bit/32bit/64bit`, `get_octet`, `get_original_*`, `get_data_elsize` | Forwarded / local alias | `get_bytes` round-trips to host via `api get_bytes`; width helpers decode from fetched bytes using seeded endianness (`get_wide_*` always little-endian). `get_original_*` alias current bytes (no pristine layer); `get_data_elsize` forwards `get_item_size`. |
| DB info | `get_inf_is_64bit`, `get_inf_is_be`, `get_inf_min_ea`, `get_inf_max_ea`, `get_inf_start_ip`, `get_inf_attr`, `get_bitness`, `inf_get_*` | Implemented from seed / generic-forwarded | Seeded by `dbinfo` line (`get_bitness` returns 64/32 from it). `get_inf_attr` handles common `INF_*` ids; `inf_*` accessors are mostly generated `shim_generic` bodies answered by host `generic_reply` from seeded fields (default 0 on miss). |
| Names | `get_name`, `decompilationcraft_get_name`, `get_ea_name`, `get_global_name`, `get_func_name`, `get_nlist_size/ea/name/idx`, `get_name_ea`, `get_name_ea_simple`, `set_name`, `set_name_ex`, `set_func_name`, `get_debug_name*`, `demangle*` | Mixed / forwarded | Name lookup uses seeded symbol table (`get_ea_name`/`get_global_name` are buffer-style `get_name` aliases). `set_name`/`set_name_ex`/`set_func_name` forward `api set_name` (flags ignored; locally recorded on `ok`). Other mutation/demangle APIs are generated `api generic`/`api mutate` bodies (defaults on host miss). |
| Functions | `get_func`, `get_func_name`, `get_func_qty`, `add_func`, `del_func`, `set_func_*`, `get_func_*`, `get_func_cmt*`, `get_next/prev_func_ea`, `calc_func_size*`, `getn_fchunk` | Mixed | `get_func`/`get_func_name` use seeded funcs and a reused fake `func_t`; `set_func_name` forwards `api set_name`; `get_func_cmt`/`get_func_cmt_ea` forward through `get_cmt`; seeded lookups (`get_func_start`, next/prev/by-num, `calc_func_size*`, `is_function_entry`, chunk=whole-func aliases) answer from the func table, `get_func_flags` returns unverified `0x8` for a seeded func. `add_func`/`del_func` and other write-shaped `set_func_*` names forward `api mutate` (host records/applies function-range and rename semantics); query spellings are generated generic bodies. |
| Segments | `getseg`, `get_segm_name`, `get_segment_name`, `get_segm_by_name`, `get_first/last/next/prev_segment_ea`, `get_segment_base/ea*`, `set_segment_name`, `get_segm_qty`, `getnseg`, `add_segm`, `set_segm_*` | Mixed | `getseg`/`get_segm_name`/`get_segm_by_name` use seeded segments and a reused fake `segment_t`; segment-ea lookups answer from the seg table (`get_segment_ea_by_sel` always BADADDR - no selector table) and `set_segment_name` renames a seeded segment locally. `add_segm*`/write-shaped `set_segm_*` forward `api mutate` (host records/applies segment add/del/range/name changes); lookups are seeded or generated generic bodies. |
| Xrefs | `get_first/next_cref_from/to`, `get_first/next_dref_from/to`, `add_cref/dref`, `xrefblk_t_*` | Mixed | First/next cref/dref iterate seeded xref table. `add_cref`/`add_dref` (+ `_ex` spellings) are generated `shim_mutate` bodies forwarding `api mutate`; the host records them in `pending_mutations` and applies `add_cref`/`add_dref` additions to its session xref table (del-xref mutate removes; switch/xrefblk spellings are generic-forwarded or safe defaults). |
| Comments / asks | `get_cmt`, `set_cmt`, `append_cmt`, `ask_yn`, `ask_str`, `ask_*` | Forwarded / mixed | `get_cmt`, `set_cmt` (repeat digit forwarded, host drops it) and asks round-trip to host. `append_cmt` is a generated `shim_mutate` body (`api mutate`, host appends the comment); other mutation/UI asks are generated generic/mutate bodies or safe defaults. |
| Bytes/items mutation | `is_code/data/unknown/head/tail/align`, `get_flags/get_full_flags`, `get_item_end/head/size`, `create_*`, `patch_*`, `put_*`, `del_items` | Forwarded / hand-written minimal + generic | `get_flags`/`get_full_flags` forward `api get_flags` (fallback known-insn 2048 else 0); `is_code`/`is_data` derive from it (approximations). `patch_*`/`put_*` forward `api patch_bytes` (seeded `db_isbe` order, 1 on host `ok` else 0) and `create_*` forward the same verb with zero bytes (no real IDB item created); `del_items` forwards `api del_items` (host deletes session heads of the containing item). `get_item_end`/`get_item_head` are composite host head walks (`prev_head`/`next_head` plus `get_item_size`); `get_item_size` forwards `insn_len` (see IDP row). `is_*`/`has_*` and remaining `get_item_*` are generated generic bodies answered by host families or `ok 0`. |
| Navigation / UI | `get_screen_ea`, `jumpto`, `get_current_widget`, `get_widget_vdui`, `open_url`, `callui`, `ui_*`, actions/choosers/forms | Minimal / generic | `get_screen_ea` returns the `cursor` seed verbatim, BADADDR when unseeded; `jumpto` forwards `api jumpto`. No real UI; remainder are generic/mutate or safe-default bodies. |
| Loader / IDB / files | `gen_file`, `load_binary_file`, `save_database`, `get_input_file_path`, `load_plugin`, `run_plugin` | Generic / defaults | No filesystem/IDB lifecycle control. |
| Plugin lifecycle (plugmod) | `plugin_t.init/run/term`, `plugmod_t` vtable dispatch (shim `main()`, not an export) | Implemented (heuristic) | `init` returning > `0x10000` is treated as a plugmod object: Itanium vs MSVC ABI detected from vtable-adjacent signatures (readability/executability checked), then virtual `run()` and the deleting destructor are dispatched and legacy slots ignored. `NULL`/`2` = keep legacy, `-1`/`0xffffffff` = unload; on doubt, log + fall back to legacy (term leaks the object). |
| IDP / UA / disasm | `get_idp_name`, `decode_insn`, `print_insn_mnem`, `get_operand_type/value`, `print_operand`, `create_insn*`, `assemble` | Forwarded / minimal | `print_insn_mnem` forwards `insn_text` (<=63 chars + NUL); `decode_insn` forwards `insn_text`+`insn_len`, fills only offsets 0/8/16/24 (ea/size/mnem*/ops*) of the caller's buffer and returns the length (fallback 4) - not a real `insn_t` ABI. `get_operand_type`/`get_operand_value` parse the stashed operand string shim-side (approximate types 0/1/2/4/5/7; register values 0) and `print_operand` copies operand n (trimmed, <=63 chars). `get_idp_name` forwards via `shim_generic_buf` (`api generic`). `create_insn` forwards `api patch_bytes` with zero bytes (no IDB item created); `assemble`/`create_insn*` mutation spellings are generic/mutate bodies or defaults. |
| Type info | `get_tinfo`, `set_tinfo`, `apply_tinfo`, `parse_decl`, `dstr_tinfo`, `tinfo_errstr`, `tinfo_t_*`, struct/enum/member APIs | Generic / mutate / 2 local | No local type library. `set_tinfo`/`apply_tinfo`/`set_tinfo_*` and named-type mutations forward `api mutate`; `parse_decl(s)` and getters forward `api generic` (default return on host miss); `dstr_tinfo`/`tinfo_errstr` are hand-written local returns (seeded cursor symbol / last til registry name, not `""`). |
| Auto analysis | `auto_wait`, `auto_is_ok`, `plan_ea`, `reanalyze_function`, `enable_auto` | Stubbed | No autoanalyzer. |
| Hex-Rays | `init_hexrays_plugin`, `term_hexrays_plugin`, `get_hexdsp_ptr`, `install_hexrays_callback`, `remove_hexrays_callback`, `decompile`, `decompile_func`, `cfunc_t_*`, `vdui_t_*`, `mba_t_*`, microcode APIs | Forwarded / minimal + real-layout shells | `init_hexrays_plugin` returns 1, `term_hexrays_plugin` 0, `get_hexdsp`/`get_hexdsp_ptr` return the `shim_hexdsp` dispatcher (16 SDK 9.5 `hexcall_t` codes wired: 129/130/199/200/201/202/435/436/560/566/567/568/574/575/656/657; 436 `hx_open_pseudocode` returns NULL headless, 201 returns 0 because `udc` parse is unmodelled, 202 returns `MERR_INSN` (-2); 199/200/574/575 manage stored callback/filter slots; unknown codes NULL + `hexdsp-unknown` log). Callback registration stores pointers in a single slot; the stored callback is invoked from the host `decompile` command and the `decompile()` export through the MS x64 variadic shape `cb(ud, event, ...)` with real `hexrays_event_t` ids (13 `hxe_print_func` → `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` → `(cfunc*)`, 109 `hxe_text_ready` → `(vdui_t*)`, 11 `hxe_interr` → `(errcode)` on failure/no-lines), firing print_func→func_printed→text_ready on a real-layout `cfunc_t` shell with fabricated `vc_printer`/`vdui_t` helpers; a nonzero return or edited `cfunc->sv` lines replaces the lines. `decompile`/`decompile_func` and SDK 9.x overloads forward `api decompile_text` and return a real-layout IDA 9.5 `cfunc_t` shell from `shim_build_cfunc` (8 rotating slots, per-line `sv`/ctree stubs, `mba` from `gen_microcode`); `gen_microcode` builds real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` from host `api microcode` wire text (synthetic `m_nop` fallback). No real lvars/ctree/optimisation semantics. |
| Debugger | `attach_process`, `continue_process`, `step_into`, `add_bpt`, `get_reg_val`, `read_dbg_memory`, `dbg` | Generic / defaults | No debugger backend; generated bodies are generic-forwarded/mutate or safe defaults. |
| Fixups / frames / entries / netnode | `get_fixup`, `get_frame`, `add_frame`, `get_entry*`, `netnode_*` | Generic-forwarded / local table | No host IDB netnode/frame/fixup model. `get_fixup` and other `get_*` spellings forward `api generic` (default on host miss); `netnode_*` are Implemented over a shim-local in-memory (node,tag) table lost at exit; other mutation/entry spellings forward `api mutate`/`api generic` or safe defaults. |
| Search | `find_bytes`, `find_text`, `find_binary`, `search_binary`, `find_code`, `find_data`, `bin_search` | Forwarded / generic | `find_bytes(ea, pat, len)` forwards `api search_bytes` (BADADDR on no reply/empty pattern). `find_binary`/`search_binary` parse the IDA text pattern shim-side (radix 16/2, nibble wildcards, SEARCH_UP) and forward `api search_bytes_mask <origin> <hex> <mask> <start> <end>` (BADADDR on no reply/empty/oversized pattern). Other `find_*`/`search_*` are generated `shim_generic` bodies (host family replies `ok -1`, i.e. BADADDR/default). |
| Misc / IDC-ish helpers | `qalloc/qfree/qstr*`, `tag_*`, `str2ea/ea2str`, `parse_json`, registry helpers | Mixed | `q*`/`tag_*` local helpers, `str2ea`/`ea2str` compute from seeded symbols/til registry, others generic/mutate or safe defaults; not real IDA runtime services. |

## Implemented / forwarded details (hand-written)

Forwarded to host over shim protocol:

- `get_bytes` (and width aliases through local decode) -> `api get_bytes <ea> <size>`
- `get_cmt` -> `api get_cmt <ea>`
- `ask_yn` -> `api ask_yn <default>`
- `ask_str` -> `api ask_str`
- `set_name`/`set_name_ex`/`set_func_name` -> `api set_name <ea> <name...>` (pending rename drained by host; recorded locally on `ok`)
- `set_cmt` -> `api set_cmt <ea> <repeat> <text...>` (pending comment drained by host)
- `get_item_size` (and `decode_insn`'s length) -> `api insn_len <ea>` (fallback 4)
- `next_head`/`prev_head` -> `api next_head|prev_head <ea> 1` (second SDK argument ignored); `next_addr`/`prev_addr` use the same head walk via `head_roundtrip`
- `print_insn_mnem`/`decode_insn` -> `api insn_text <ea>` (`ok <mnemonic>\t<operands>`)
- `get_func_cmt`/`get_func_cmt_ea` -> through `get_cmt` -> `api get_cmt <ea>`
- `get_operand_type`/`get_operand_value`/`print_operand`: no new host verb - shim-side parse of the stashed `insn_text` operand string (approximate)
- `get_flags`/`get_full_flags` -> `api get_flags <ea>` (`ok <dec>`; fallback known-insn 2048 else 0); `is_code`/`is_data` derive from it
- `find_bytes` -> `api search_bytes <ea> <hexbytes>` (`ok <addr|BADADDR>`);
  `find_binary`/`search_binary` -> `api search_bytes_mask <origin> <hex> <mask> <start> <end>`
- 1128 generated generic bodies (1056 `shim_generic` scalar +
  72 `shim_generic_buf` buffer-first) ->
  `api generic <name> <a1 hex> <a2 dec>` (`ok <dec> [<string>]`; host
  miss/bare `ok` falls back to the body's default return); the host
  `generic_reply` answers seg/func/is/has/head/xref/inf/flag/
  operand/item/cmt/entry/name-type families from Session data and
  `find_*`/`search_*` with `ok -1` (BADADDR); 522 of the 1128 names
  match no family and receive bare `ok 0`
- 369 generated `shim_mutate` bodies ->
  `api mutate <name> <a1 hex> <a2 dec> <a3 hex> [<text>]` (host records
  every request in `pending_mutations`, drained by `take_mutations`, and
  applies rename/comment/func-seg-range/xref semantics where clear; many
  are recorded only; host verdict drives the return, former default on miss)
- `patch_*`/`put_*` -> `api patch_bytes <ea> <hexbytes>` (values in seeded `db_isbe` order; 1 on host `ok` else 0); `create_*` -> same verb with zero bytes (`create_insn` zeroes `get_item_size(ea)` bytes) - no real IDB item is created; `del_items` forwards `api del_items <ea> <flags>` (host `ok 1`/`ok 0` drives the return)
- `init_hexrays_plugin` -> 1, `term_hexrays_plugin` -> 0, `get_hexdsp`/`get_hexdsp_ptr` -> `shim_hexdsp` dispatcher (local; codes listed in the Hex-Rays row above)
- `decompile`/`decompile_func` -> `api decompile_text <ea>`: multi-line reply `ok <nlines>` + n raw lines; returns a real-layout IDA 9.5 `cfunc_t` shell built by `shim_build_cfunc` (8 rotating slots; per-line `sv`/ctree stubs, `mba` from `gen_microcode`), NULL on failure
- `gen_microcode` -> `api microcode <ea>`: multi-line reply `ok <nlines> [<func_ea_hex>]` + `BLOCK`/`INSN` wire lines; builds real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` (synthetic single `m_nop` block fallback when host has no microcode)
- host `decompile` command and `decompile()` export invoke a stored Hex-Rays callback through the verified MS x64 variadic shape `cb(ud, event, ...)` (real event ids 13/14/109 in sequence, or 11 on failure; real-layout cfunc shell plus fabricated vc_printer/vdui helpers; lines replaced iff ret!=0 or edited `cfunc->sv` lines differ) before echoing/returning

Local seeded-state handlers:

- names: `get_name`, `decompilationcraft_get_name`, `get_ea_name`, `get_global_name`,
  `get_func_name`, `get_nlist_size`, `get_nlist_ea`, `get_nlist_name`, `get_nlist_idx`,
  `get_name_ea`, `get_name_ea_simple`
- funcs/segments: `get_func`, `getseg`, `get_segm_name`, `get_segment_name`,
  `get_segm_by_name`, `get_func_start`, `get_next/prev_func_ea` (+ `*_function_addr`
  aliases), `get_func_ea_by_num`, `calc_func_size*`, `is_function_entry`,
  `get_fchunk_start`, `get_fchunk_ea_by_num`, `getn_fchunk`, `get_func_flags`
  (unverified `0x8` marker), `get_first/last/next/prev_segment_ea`,
  `get_segment_base`, `get_segment_ea*`, `set_segment_name` (local rename)
- dbinfo: `get_inf_is_64bit`, `get_inf_is_be`, `get_inf_min_ea`, `get_inf_max_ea`,
  `get_inf_start_ip`, `get_inf_attr`, `get_bitness` (64/32)
- cursor seed: `get_screen_ea` (returns the `cursor` seed, BADADDR when unseeded)
- xrefs: `get_first_cref_from/to`, `get_next_cref_from/to`,
  `get_first_dref_from/to`, `get_next_dref_from/to`
- misc: `is_loaded` (seeded segment containment), `get_item_end/head`
  (composite host head walks plus forwarded `insn_len`); `next_addr`/`prev_addr`
  are host-forwarded head walks listed above

Safe no-op / placeholder handlers (exported intentionally):

- Hex-Rays registration: `install_hexrays_callback`, `install_decompile_callback`,
  `register_decompile_callback`, `add_decompiler_callback`, `hook_decompiler_callback`
  (store callback+user_data in a single slot, return 1; invoked only by the host
  `decompile` command - see above) and `remove_hexrays_callback` (clears a matching
  slot, returns 1 iff it matched)
- output/log: `msg`, `warning`, `info`, `qprintf`, `qsnprintf`, `qstrncpy`
- disasm/item: `decode_insn` fills only offsets 0/8/16/24 of the caller's buffer
  (ea/size/mnem*/ops* into a static stash) - see forwarded list; not a real `insn_t`

## Honest limitations

- **No real IDB mutation/UI/optimisation semantics.** Generated bodies forward
  through `api generic` (1128 names) or `api mutate` (369 write-shaped names,
  recorded in `pending_mutations` with clear session-table semantics applied),
  or compute over shim-local tables (netnode/til/str2ea helpers); the remaining
  safe-default local directs (e.g. headless graph viewer creators returning
  NULL) only satisfy imports. `api mutate` does not persist a real IDB.
- **Real-layout Hex-Rays shells, synthetic contents.** `decompile`/
  `decompile_func` and the SDK 9.x overloads return an IDA 9.5-layout
  `cfunc_t` shell (`shim_build_cfunc`: entry_ea/mba/body/sv/... at verified SDK
  offsets, 8 rotating slots) filled with per-line `sv` strings and stub ctree
  items; there is no real lvars/ctree/decompilation state. `gen_microcode`
  builds real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` from the host
  `api microcode` wire text (synthetic single `m_nop` block fallback when the
  host supplies no microcode for `ea`), so microcode filters are stored but
  never invoked. Stored callbacks are invoked from the host `decompile`
  command and the `decompile()` export through the verified MS x64 variadic
  shape `cb(ud, event, ...)` with real `hexrays_event_t` ids (13/14/109 in
  sequence, 11 on failure/no-lines) over the real-layout cfunc shell and
  fabricated `vc_printer_t`/`vdui_t` helper structs; a callback written
  against richer real 9.5 cfunc contents (real ctree/lvars) will not find
  them populated.
- **Plugmod dispatch is heuristic.** The Itanium/MSVC plugmod ABI is inferred
  from vtable-adjacent signatures; on doubt the shim logs and falls back to the
  legacy `run`/`term` pointers (for `term`, leaking the plugmod object).
- **EA32 (`ida.exe`) width limits.** The EA32 variant (x86-64 PE,
  `ea_t` = `uint32_t`, selected by the plugin's `ida.exe` import name or
  the `DECOMPILATIONCRAFT_IDA_SHIM` override) narrows every exported EA
  parameter/return and fabricated-struct EA field to 32 bits; the host
  warns at `init` when the database reaches >= 4 GiB, above which EAs
  truncate in the shim (seeding and internal tables stay 64-bit).
  Struct EA-field offsets shift accordingly (cfunc is the real-layout IDA 9.5
  shell; see the Hex-Rays bullet above). True i386 (PE32) plugins for IDA <= 6.95 are
  not supported by either variant.
- **No debugger, type library, autoanalysis, graph/UI, or persistent IDB
  model.** `netnode_*` is only a shim-local in-memory table; other APIs in
  those areas return safe defaults, or an `api generic`/`api mutate` host answer
  where a generated forwarder exists.
- **Data-layout approximations are minimal.** `get_func`/`getseg` return pointers to
  reused static fake structs containing only a few fields (`start_ea/end_ea/...`);
  offsets beyond those fields are not trustworthy.
- **`next_head`/`prev_head` ignore the second SDK argument** (max/min ea) and
  forward `api next_head|prev_head <ea> 1` to the host head table (BADADDR when
  exhausted or no reply). `get_item_size` falls back to 4 when `insn_len` has no
  usable reply; `decode_insn`'s fabricated layout (offsets 0/8/16/24 only) is
  not a real `insn_t` ABI. `get_operand_type`/`get_operand_value` are
  string-parse approximations over the same stash, and `get_func_flags`' `0x8`
  is an unverified marker bit, not a verified SDK flag.
- **ABI caveat:** the 1497 generated bodies (1128 generic + 369 mutate)
  are declared with four `unsigned long long` parameters (buffer-first
  generic bodies take a `char *` first argument) for link compatibility;
  this relies on the x64 MS ABI caller-owned argument passing and is safe
  for generic wrappers, but it is not a typed ABI match for the real
  signatures. (The 290 local/direct exports are typed.)
  In the EA32 (`ida.exe`) build the generated bodies' four arguments
  are `shim_ea_t` (`uint32_t`), so a caller passing an EA above 2^32 in
  a register has it truncated at the shim boundary; the argument is
  widened to `unsigned long long` only for the internal
  `shim_generic`/`api generic` wire call.
- **Coverage is name/symbol coverage**, not behavioral coverage. "Exported" means
  the symbol exists in `shim.c` and in `ida64.def`/`ida32.def` (identical
  name lists, `LIBRARY` line aside); only the rows above marked
  implemented/forwarded/generic-forwarded have host-backed or seeded behavior
  (generic-forwarded answers are host-dependent and default on a miss).

## Regenerating `ida64.def`

`ida64.def` is generated from exported symbols in `shim.c` and on disk lists
all 1787. `ida32.def` is the same generated name list with its
`LIBRARY ida.exe` line substituted for `LIBRARY ida64.exe` (no other
difference). (The regex must allow a pointer return type attached to the name -
`void *get_func(` - via `[\w\*\s]*?`; the previous `[\w\*\s]+` form missed the
eleven pointer-returning names `qstrncpy`, `get_func`, `getseg`, `getn_fchunk`,
`decompile`, `decompile_func`, `get_nlist_name`, `get_segm_by_name`,
`dstr_tinfo`, `tinfo_errstr`, `get_hexdsp_ptr`. Two later additions broke the
old single-regex form: the `shim_decompile_sdk9_*` definitions carry their
export names (`_Z9decompile...`) only in `__asm__` labels on their declarations,
and `callui` is a function-pointer variable with no `(`. The script below maps
the asm labels, adds `callui`, and de-duplicates the 3 prototype lines
(`gen_microcode`, the two sdk9 declarations); it yields the same 1787-name
set as the on-disk def (order can differ where gap exports were appended to
the def). There is no `STUB_*` pass any more: every export is an explicit
`dllexport` line (1787 definitions plus 3 prototype declarations; 0
`STUB_`), so the single dllexport loop below suffices.)

```sh
python3 - <<'PY'
import re
text=open('shim.c').read()
asm={}
for line in text.splitlines():
    ma=re.search(r'__asm__\("([^"]+)"\)',line)
    if ma and 'dllexport' in line:
        mn=re.search(r'dllexport\)\s+[\w\*\s]*?(\w+)\s*\(',line)
        if mn: asm[mn.group(1)]=ma.group(1)
names=[]; seen=set()
for line in text.splitlines():
    if '__declspec(dllexport)' not in line or line.lstrip().startswith('#define'): continue
    if '= shim_callui_dispatch;' in line: n='callui'
    else:
        m=re.search(r'__declspec\(dllexport\)\s+[\w\*\s]*?(\w+)\s*\(',line)
        if not m: continue
        n=asm.get(m.group(1),m.group(1))
    if n not in seen: seen.add(n); names.append(n)
open('ida64.def','w').write('LIBRARY ida64.exe\nEXPORTS\n' + ''.join('    '+n+'\n' for n in names))
print(len(names))
PY
```
