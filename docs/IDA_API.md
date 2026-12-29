# IDA API mapping — Wine shim (`ida64.exe`)

Generated from the actual shim source at the snapshot below; no `cargo` build was run for this document. Every count in this file is derived from the stated `grep` commands over `tools/wine-ida-shim/shim.c` at that snapshot. Note: `shim.c` was being edited in parallel during generation — the md5 below pins the exact source these counts describe; re-run the commands to re-derive them against a newer source.

## Snapshot and reproduction

- Source: `tools/wine-ida-shim/shim.c` — 15345 lines, md5 `86ff6d78292ef94535fe6135dfb793e2` (audited 2027-01-01; the per-status/per-group tables below still describe the 13441-line snapshot md5 `6305b711633f71a62724b1af02788ca5` and were not recomputed — their totals sum to 1727, not 1787, a pre-existing inconsistency flagged in this audit)
- Generated: 2026-12-30; counts below re-audited 2027-01-01
- Missing-list input: `/tmp/opencode/ida-api-gaps.txt` — ephemeral scratch file, **not present in the tree now** (it was 735 lines, md5 `de01b515a1c4cf2a9c862397953a4152` when captured; see §7).

```sh
md5sum tools/wine-ida-shim/shim.c
wc -l tools/wine-ida-shim/shim.c tools/wine-ida-shim/ida64.def
grep -c dllexport   tools/wine-ida-shim/shim.c
grep -c STUB_       tools/wine-ida-shim/shim.c
grep -c api_roundtrip tools/wine-ida-shim/shim.c
grep -n dllexport   tools/wine-ida-shim/shim.c
grep -n api_roundtrip tools/wine-ida-shim/shim.c
grep -n shim_generic tools/wine-ida-shim/shim.c
grep -n invoke_decompile_callback tools/wine-ida-shim/shim.c
nm tools/wine-ida-shim/build/libida64.a | grep -c " T "
```

| `grep` count | Lines | Meaning |
|---|---:|---|
| `grep -c dllexport` | 1790 | All exports are explicit `__declspec(dllexport)` definitions (the `STUB_*` macros were expanded into generated bodies; no macro definitions remain); 1790 lines = 1787 definitions + 3 prototype lines (`gen_microcode`, two `shim_decompile_sdk9_*` asm-labelled declarations); the `callui` variable definition is among the 1787 |
| `grep -c STUB_` | 0 | 0 invocations at this snapshot (generated bodies below replace the former macro stubs) |
| `grep -c api_roundtrip` | 18 | 1 definition + 17 call sites |
| Derived total exports | **1787** | 1787 distinct def names (definitions de-duplicated; exe table adds 2 MSVC aliases, see next row) |
| `ida64.def` exports | 1787 | 1789 lines total incl. `LIBRARY`/`EXPORTS` headers (md5 `dcf420c17ce52ffbc05f662285762dd7`); `ida32.def` identical names, md5 `0861fc3c857210354e3c17f82b5dc2d0` |
| `nm build/libida64.a` `T` symbols | 1787 | Built import libraries (`libida64.a`/`libida32.a`) advertise the same 1787 names; the built `ida64.exe`/`ida.exe` export tables hold 1789 entries (0x6fd): 1787 def names + 2 MSVC-mangled `decompile` aliases (`msvc_decompile.def`), RVAs equal to the Itanium `_Z9decompile...` exports |

Arithmetic check: every export is an explicit `dllexport` definition at this snapshot (`grep -c dllexport` = 1790 lines = 1787 definitions + 3 prototypes; `grep -c STUB_` = 0). Brace-scanning the 1787 dllexport bodies by body shape gives 1056 calling `shim_generic(`, 72 calling `shim_generic_buf(`, 369 calling `shim_mutate(`, and 290 local/direct bodies (hand-written, netnode table, helpers, including the `callui` initializer). There are no generated trivial stub bodies; the remaining safe-default local directs are the three headless graph viewer creators (`create_graph_viewer`/`new_graph_viewer`/`viewer_get_gli`, returning `NULL`). `next_addr`/`prev_addr` forward the host head walks (`api next_head`/`prev_head`), and the exported `plugin_t_*` symbols are generated `shim_generic` bodies (`api generic`, host replies `ok 0`).

## Status definitions

| Status | Meaning |
|---|---|
| **Implemented** | Real local logic in the shim (formatting, copying, storing a callback); no host round-trip and no seeded table. |
| **Forwarded** | Synchronous host round-trip through the line protocol (`api <verb> ...`, see `src/plugins/wine.rs`); the host's answer drives the return value. Aliases that call a forwarded helper locally count as Forwarded. `decompile` is Forwarded but bypasses `api_roundtrip` (direct `printf`/`read_line`). Generated bodies calling `shim_generic`/`shim_generic_buf` (`api generic <name> <a1> <a2>`) or `shim_mutate` (`api mutate <name> <a1> <a2> <a3> [<text>]`) count as Forwarded: the host's decimal/string reply drives the return, with the documented default on a miss/bare `ok`; `shim_mutate` requests are also recorded in host `pending_mutations` (drained by `take_mutations`), with clear rename/comment/func/seg/xref semantics applied. |
| **Seeded** | Answered locally from tables the host seeds at startup (`dbinfo`, `cursor`, `seg`, `xref`, `func`, `names` lines consumed in the shim `main` loop). |
| **Stub** | Safe default only: remaining hand-written stub directs (e.g. the three headless graph viewer creators returning `NULL`) return a trivial constant/`NULL`/`ea`/`ea±1` with no host round-trip and no log. Former generated trivial bodies no longer exist: generated bodies call `shim_generic`/`shim_generic_buf` (`api generic`), `shim_mutate` (`api mutate`), or compute locally, with their former defaults only as host-miss fallbacks. A stub resolves the import; it does not emulate IDA behaviour and must not mutate host state. |

## Totals by status (historical snapshot — 13441-line source)

Historical snapshot (13441 lines, md5 `6305b711633f71a62724b1af02788ca5`); its status counts sum to 1727, not the current 1787, and are kept only as the earlier audit record.

| Status | Exports |
|---|---:|
| Implemented | 57 |
| Forwarded | 1603 |
| Seeded | 62 |
| Stub | 5 |
| **Total** | **1727** |

Current snapshot (15345 lines, md5 `86ff6d78292ef94535fe6135dfb793e2`): 1787 exports; body shapes ~1056 `shim_generic`, 72 `shim_generic_buf`, 369 `shim_mutate`, ~290 local/direct; 0 `STUB_` macros.

Generated-body kinds (historical snapshot — 13441-line source, superseded by the current line above):

| Generated body | Exports | Returns |
|---|---:|---|
| `shim_generic` (scalar) | 1094 | Forwarded: `api generic` host reply decimal/string drives return; default on miss (78 string-reply bodies return the reply string length when the host dec is 0) |
| `shim_generic_buf` (buffer-first) | 72 | Forwarded: reply string copied to buf (≤63 chars or bufsize−1), returns length/host dec |
| `shim_mutate` | 366 | Forwarded: `api mutate` recorded by host (`pending_mutations`/`take_mutations`), clear semantics applied (renames/comments/func-seg ranges/xrefs); host verdict drives return, former default on miss |
| Manual in-memory completions in the generated region | 8 | Implemented/Seeded: `netnode_new`, `serialize_tinfo`, `tinfo_t_serialize`, `load_til_header`, `sort_til`, `compact_til`, `str2ea`, `ea2str` (til registry / netnode table / seeded names) |
| `netnode_*` in-memory table (`shim_netnode_*`) | 23 | Implemented: local static (node,tag) table, no host round-trip |
| **Total generated bodies** | **1563** | Stub now sits only in the hand-written directs: `create_graph_viewer`/`new_graph_viewer`/`viewer_get_gli` (headless graph NULLs) and `next_addr`/`prev_addr` (±1 directs) = 5; Forwarded-generated (1532 incl. mutate) sit in the Forwarded total above |

## Totals by group (historical snapshot — 13441-line source)

Historical snapshot (13441 lines, md5 `6305b711633f71a62724b1af02788ca5`); its row totals sum to 1727, not current 1787 (the table's original column subtotals also did not reconcile with the rows — the current snapshot summary above is authoritative).

| Group | Implemented | Forwarded | Seeded | Stub | Total |
|---|---:|---:|---:|---:|---:|
| Logging | 6 | 0 | 0 | 8 | 14 |
| INF | 0 | 10 | 7 | 61 | 78 |
| Names | 0 | 46 | 10 | 38 | 94 |
| Funcs | 0 | 54 | 16 | 79 | 149 |
| Segments | 0 | 40 | 15 | 67 | 122 |
| Bytes | 0 | 48 | 1 | 2 | 51 |
| Xrefs | 0 | 22 | 8 | 33 | 63 |
| Heads/operands | 0 | 47 | 0 | 59 | 106 |
| Comments | 0 | 10 | 0 | 10 | 20 |
| UI/ask | 0 | 25 | 1 | 75 | 101 |
| Typeinf | 5 | 106 | 1 | 213 | 325 |
| Graph | 0 | 0 | 0 | 6 | 6 |
| Netnode | 23 | 0 | 0 | 5 | 28 |
| Debugger | 0 | 9 | 0 | 32 | 41 |
| Hex-Rays | 9 | 9 | 0 | 63 | 81 |
| Other | 8 | 155 | 1 | 284 | 448 |
| **Total** | **43** | **579** | **59** | **1046** | **1727** |

Grouping rule: a name is placed in exactly one group. Direct exports carry hand assignments where IDA headers/suffixes overlap (e.g. `get_func_name`→Funcs, `get_segm_name`→Segments, `get_bitness`→INF, `*_cmt`→Comments before Funcs); generated bodies are classified by name tokens in the order Hex-Rays → Netnode → INF → Graph → Debugger → Segments → Heads-token bodies → Typeinf → Xrefs → Bytes → Comments → Funcs → Names → Heads/operands → Logging → UI/ask → Other. `Other` is the residual generated-body surface (search `find_*`, file/loader/plugin, auto-analysis, entry/fixup/frame/import, registry, `q*` utilities, processor helpers) needed so the group column sums to the grep-derived total; its full membership is in Appendix A.

## Host round-trip verbs (`api_roundtrip`)

`api_roundtrip(request, reply)` prints one `api ...` line and reads one reply line (`ok` / `ok <payload>` / host error text). Literal request lines found by `grep -n '"api '`:

- line 627: `snprintf(request, sizeof(request), "api get_bytes %llx %llu",`
- line 690: `snprintf(request, sizeof(request), "api ask_yn %d", defanswer);`
- line 701: `if (!api_roundtrip("api ask_str", reply)) return 0;`
- line 710: `snprintf(request, sizeof(request), "api get_cmt %llx", ea);`
- line 742: `snprintf(request, sizeof(request), "api generic %s %llx %llu",`
- line 844/847: `snprintf(request, sizeof(request), "api mutate %s %llx %llu %llx [%s]",`
- line 892: `snprintf(request, sizeof(request), "api set_name %llx %s", ea, name ? name : "");`
- line 911: `snprintf(request, sizeof(request), "api set_cmt %llx %d %s",`
- line 923: `snprintf(request, sizeof(request), "api insn_len %llx", ea);`
- line 951: `snprintf(request, sizeof(request), "api %s %llx 1", verb, ea);`
- line 981: `snprintf(request, sizeof(request), "api insn_text %llx", ea);`
- line 1811: `snprintf(request, sizeof(request), "api decompile_text %llx", ea);`
- line 2481: `snprintf(request, sizeof(request), "api microcode %llx", ea);`
- line 3038: `pos = (size_t)snprintf(request, cap, "api patch_bytes %llx ", ea);`
- line 3093: `snprintf(request, sizeof(request), "api get_flags %llx", ea);`
- line 3513: `snprintf(request, sizeof(request), "api del_items %llx %d", ea, flags);`
- line 4350: `used = (size_t)snprintf(request, cap, "api search_bytes %llx ", ea);`
- line 4502: `used = (size_t)snprintf(request, cap, "api search_bytes_mask %llx ", origin);`
- line 4751: `snprintf(request, sizeof(request), "api jumpto %llx", ea);`

| Verb | Via | Export(s) |
|---|---|---|
| `get_bytes` | `api_roundtrip` (`fetch_bytes`) | `get_bytes`, `get_byte`, `get_word`, `get_dword`, `get_qword`, `get_16bit/32/64`, `get_octet`, `get_original_*` and width aliases (25 Forwarded byte exports) |
| `ask_yn` | `api_roundtrip` | `ask_yn` (question text dropped; only `defanswer` forwarded) |
| `ask_str` | `api_roundtrip` (literal request) | `ask_str` (prompt text dropped) |
| `get_cmt` | `api_roundtrip` | `get_cmt` (`rpt` ignored); `get_func_cmt[_ea]` delegate to it |
| `set_name` | `api_roundtrip` | `set_name`, `set_name_ex`, `set_func_name` (flags ignored; local seeded table updated on `ok`) |
| `set_cmt` | `api_roundtrip` | `set_cmt` |
| `insn_len` | `api_roundtrip` (`fetch_insn_len`) | `get_item_size` (fallback 4), `decode_insn`, `get_data_elsize` |
| `insn_text` | `api_roundtrip` (`fetch_insn_text`) | `print_insn_mnem`, `decode_insn`, `get_operand_type`, `get_operand_value`, `print_operand` (shim-side parse of the cached operand string) |
| `next_head` / `prev_head` | `api_roundtrip` via `api %s <ea> 1` (`head_roundtrip`) | `next_head`, `prev_head` (bound argument ignored) |
| `get_flags` | `api_roundtrip` | `get_flags`, `get_full_flags` (alias); `is_code`/`is_data` delegate to it (`is_data` also via `get_item_size`). On non-ok reply falls back to `insn_text` success (2048/0) |
| `search_bytes` | `api_roundtrip` | `find_bytes` |
| `search_bytes_mask` | `api_roundtrip` via `shim_search_binary` | `find_binary`, `search_binary` (radix-16/2 pattern parser, bank of bytes+mask; `SEARCH_UP` direction) |
| `del_items` | `api_roundtrip` | `del_items` (host deletes session heads of the item containing `ea`; `flags` forwarded, `n` ignored) |
| `jumpto` | `api_roundtrip` | `jumpto` (seg arg ignored) |
| `patch_bytes` | `api_roundtrip` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_forward_zero_bytes` | `patch_byte/word/dword/qword`, `patch_bytes`, `put_byte/word/dword/qword`, `put_bytes` (values encoded in seeded `db_isbe` order), and `create_insn`/`create_data`/`create_byte/word/dword/qword`/`create_strlit`/`create_struct`/`create_align` (zero bytes; `create_insn` zeroes `get_item_size(ea)` bytes). Returns 1 on host `ok` else 0; no real IDB item is created. `del_items` forwards `api del_items` (above) |
| `generic` | `api_roundtrip` via `shim_generic`/`shim_generic_buf` | 1128 generated bodies (1056 scalar `shim_generic` + 72 buffer-first `shim_generic_buf`): `api generic <funcname> <a1_hex> <a2_dec>` -> `ok <dec> [<string>]`; host miss/bare `ok` falls back to the body's default return; 522 of the 1128 names match no `generic_reply` family and receive bare `ok 0`. Write-shaped generated bodies use `api mutate` below |
| `mutate` | `api_roundtrip` via `shim_mutate` | 369 generated write-shaped bodies (`set_*`/`add_*`/`del_*` and kin): `api mutate <name> <a1_hex> <a2_dec> <a3_hex> [<text>]` -> `ok <dec> [<string>]`; host records every request in `pending_mutations` and applies clear xref/func/segment/name/comment semantics; many are recorded only; verdict drives return, default on miss |
| `microcode` | **not** `api_roundtrip` — direct `printf` + `read_line` (multi-line, like `decompile_text`) | `gen_microcode` / `cfunc` builder: `api microcode <ea_hex>` -> `ok <nlines> [<func_ea_hex>]` + `BLOCK`/`INSN` wire lines building real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` (synthetic `m_nop` block fallback) |
| `decompile_text` | **not** `api_roundtrip` — direct `printf` + `read_line` | `decompile`, `decompile_func` (builds a real-layout IDA 9.5 `cfunc_t` shell in 8 rotating slots) |

Distinct verbs sent by the shim: **20** (18 literal: `ask_str`, `ask_yn`, `decompile_text`, `del_items`, `generic`, `get_bytes`, `get_cmt`, `get_flags`, `insn_len`, `insn_text`, `jumpto`, `microcode`, `mutate`, `patch_bytes`, `search_bytes`, `search_bytes_mask`, `set_cmt`, `set_name`; plus dynamic: `next_head`, `prev_head`). The host also keeps the dead `operand_value`/`operand_type` handlers, which no shim code sends. Current export body shapes are given in the Snapshot section above (not the historical 579/509 totals).

## Groups — direct exports (historical 13441-line snapshot, except re-audited rows)

Generated-body membership per group is summarised here and listed in full in Appendix A; the per-group counts and Stub labels below are from the 13441-line snapshot unless a row is explicitly updated. Current body-shape totals are in the Snapshot/Arithmetic check and §Totals by status above. In the historical snapshot, generated trivial bodies and trivial directs (constant/`ea±1`) returned their default without logging or host effect.

### Logging — 14 total (Implemented 7, Forwarded 0, Seeded 0, Stub 7)

`pro.h` logging/`q*` formatting. All hand-written; `qstrcpy`-family aliases beyond `qstrncpy` are generated Stub bodies in Other/Logging (see Appendix).

| Export | Status | Mechanism |
|---|---|---|
| `msg` (line 205) | Implemented | Local formatting to shim log (`log_line`/`vlog`); no host round-trip. |
| `warning` (line 208) | Implemented | Local formatting to shim log (`log_line`/`vlog`); no host round-trip. |
| `info` (line 211) | Implemented | Local formatting to shim log (`log_line`/`vlog`); no host round-trip. |
| `qprintf` (line 214) | Implemented | Local formatting to shim log (`log_line`/`vlog`); no host round-trip. |
| `qsnprintf` (line 219) | Implemented | Local formatting to shim log (`log_line`/`vlog`); no host round-trip. |
| `qstrncpy` (line 229) | Implemented | Local formatting to shim log (`log_line`/`vlog`); no host round-trip. |

Generated bodies: **7** (Forwarded via `shim_generic`/`shim_generic_buf` ×0; Stub trivial ×7; `qsnprintf_ascii` is now Implemented — variadic `vsnprintf` over the caller buffer). First names: `msg_clear`, `say_line`, `warning_auto`, `nomem`, `vwarning`, `vinfo`, `info_auto`.

### INF — 78 total (Implemented 0, Forwarded 7, Seeded 10, Stub 61)

Database-info accessors. The seven hand-written ones read seeded `dbinfo`; the long tail of `inf_*`/`inf_get_*` spellings are generated bodies (Forwarded-generic or Stub trivial; see summary below).

| Export | Status | Mechanism |
|---|---|---|
| `get_inf_is_64bit` (line 394) | Seeded | Seeded `dbinfo` fields (`is64/isbe/min/max/entry`); unknown `INF_*` ids return 0 in `get_inf_attr`. |
| `get_bitness` (line 397) | Seeded | Seeded `dbinfo` fields (`is64/isbe/min/max/entry`); unknown `INF_*` ids return 0 in `get_inf_attr`. |
| `get_inf_is_be` (line 398) | Seeded | Seeded `dbinfo` fields (`is64/isbe/min/max/entry`); unknown `INF_*` ids return 0 in `get_inf_attr`. |
| `get_inf_min_ea` (line 399) | Seeded | Seeded `dbinfo` fields (`is64/isbe/min/max/entry`); unknown `INF_*` ids return 0 in `get_inf_attr`. |
| `get_inf_max_ea` (line 400) | Seeded | Seeded `dbinfo` fields (`is64/isbe/min/max/entry`); unknown `INF_*` ids return 0 in `get_inf_attr`. |
| `get_inf_start_ip` (line 401) | Seeded | Seeded `dbinfo` fields (`is64/isbe/min/max/entry`); unknown `INF_*` ids return 0 in `get_inf_attr`. |
| `get_inf_attr` (line 414) | Seeded | Seeded `dbinfo` fields (`is64/isbe/min/max/entry`); unknown `INF_*` ids return 0 in `get_inf_attr`. |

Generated bodies: **68** (Forwarded via `shim_generic`/`shim_generic_buf` ×7; Stub trivial ×61; `get_imagebase`/`get_imagebase_addr`/`inf_get_imagebase` are now Seeded — seeded `db_min_ea`, as `INF_IMAGEBASE` maps to min_ea). First names: `get_inf_version`, `is_32bit`, `is_64bit`, `is_be`, `inf_is_32bit`, `inf_is_64bit_exactly`, `inf_is_be`, `inf_is_dll`, `inf_get_min_ea`, `inf_get_max_ea`, `inf_get_start_ip`, `inf_get_start_ea` … (full list in Appendix A).

### Names — 94 total (Implemented 0, Forwarded 44, Seeded 12, Stub 38)

Name lookup/mutation. Lookup is Seeded (incl. `get_ea_name`/`get_global_name` buffer aliases of `get_name`); mutation is Forwarded (`set_name`); colour/visibility/demangle spellings are stubs.

| Export | Status | Mechanism |
|---|---|---|
| `decompilationcraft_get_name` (line 270) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `get_name` (line 286) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `set_name` (line 695) | Forwarded | Forwards `api set_name <ea> <name...>`; flags ignored; records name locally on `ok`. |
| `set_name_ex` (line 706) | Forwarded | Forwards `api set_name <ea> <name...>`; flags ignored; records name locally on `ok`. |
| `has_any_name` (line 1515) | Stub | Direct trivial stub: constant/identity return, no host effect (see caveats). |
| `has_user_name` (line 1516) | Stub | Direct trivial stub: constant/identity return, no host effect (see caveats). |
| `get_ea_name` (line 1635) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `get_global_name` (line 1639) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `get_nlist_size` (line 1680) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `get_nlist_ea` (line 1681) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `get_nlist_name` (line 1682) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `get_nlist_idx` (line 1683) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `get_name_ea_simple` (line 1750) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |
| `get_name_ea` (line 1759) | Seeded | Lookup in seeded symbol table (`names` seed lines, incl. local `record_local_name`); `get_ea_name`/`get_global_name` are buffer-style aliases of `get_name`. |

Generated bodies: **78** (Forwarded via `shim_generic`/`shim_generic_buf` ×42; Stub trivial ×36; `get_next_name_ea`/`get_prev_name_ea` are now Seeded — nearest seeded `syms[]` addresses around the ea). First names: `force_name`, `del_global_name`, `get_name_value`, `get_name_base_ea`, `get_name_color`, `set_name_color`, `is_public_name`, `make_name_public`, `make_name_non_public`, `make_name_weak`, `make_name_non_weak`, `hide_name`, `show_name` … (full list in Appendix A).

### Funcs — 149 total (Implemented 0, Forwarded 48, Seeded 22, Stub 79)

Function lookup/navigation is Seeded from the func table (chunks double as funcs; `calc_func_size` = end−start); creation/deletion/range APIs are stubs.

| Export | Status | Mechanism |
|---|---|---|
| `get_func_name` (line 301) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_func` (line 335) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `set_func_name` (line 710) | Forwarded | Forwards `api set_name <ea> <name...>` (via `set_name`). |
| `get_func_flags` (line 1081) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_func_start` (line 1088) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_func_ea_by_num` (line 1097) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_next_func_ea` (line 1100) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_prev_func_ea` (line 1108) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_next_function_addr` (line 1119) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_prev_function_addr` (line 1122) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_fchunk_start` (line 1126) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_fchunk_ea_by_num` (line 1129) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `getn_fchunk` (line 1132) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `calc_func_size` (line 1140) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `calc_func_size_ea` (line 1147) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `is_function_entry` (line 1150) | Seeded | Lookup in seeded func table (incl. chunks-as-funcs, `calc_func_size` = end−start, `get_func_flags` 0x8 seeded marker); `get_func`/`getn_fchunk` return one reused fake `func_t`. |
| `get_func_attr` (line 1161) | Seeded | Seeded func table: attr 0 START→start/`BADADDR`, 1 END→end/`BADADDR`, 4 FLAGS→0x8 seeded marker/0, 6 SIZE→end−start/0, other attr→0. |

Generated bodies: **126** (Forwarded via `shim_generic`/`shim_generic_buf` ×47; Stub trivial ×79; `get_func_chunk`/`get_next_func`/`get_prev_func`/`getn_func`/`get_func_qty`/`get_func_ex` are now Seeded — delegate to the seeded `*_ea` helpers + `get_func()` fake `func_t`, count = seeded `nfuncs`). First names: `add_func`, `del_func`, `set_func_start`, `set_func_end`, `reanalyze_function`, `update_func`, `get_func_num`, `func_contains`, `is_func_entry`, `is_func_tail` … (full list in Appendix A).

### Segments — 122 total (Implemented 0, Forwarded 31, Seeded 24, Stub 67)

Segment lookup/navigation is Seeded from the seg table (`getseg`/`get_segm_name`/`get_segm_by_name`/`get_segment_name` share one reused fake `segment_t`; `set_segment_name` renames locally); `add_segm`/`set_segm_*`/group-selector APIs are stubs.

| Export | Status | Mechanism |
|---|---|---|
| `getseg` (line 351) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segm_name` (line 364) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segment_name` (line 390) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_first_segment_ea` (line 1199) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_last_segment_ea` (line 1206) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_next_segment_ea` (line 1217) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_prev_segment_ea` (line 1225) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segment_base` (line 1236) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segment_ea` (line 1239) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segment_ea_by_name` (line 1242) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segment_ea_by_num` (line 1249) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segment_ea_by_sel` (line 1252) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `set_segment_name` (line 1256) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segm_by_name` (line 2034) | Seeded | Lookup in seeded seg table; fake `segment_t` (start@0/end@8/perm@16), reused single buffer; `get_segment_name` aliases `get_segm_name`; `set_segment_name` renames the seeded entry locally (no host round-trip); `get_segment_ea_by_sel` always `BADADDR` (no selector table seeded). |
| `get_segm_attr` (line 1279) | Seeded | Seeded seg table (segment resolved by seg ptr start or containing ea): attr 0 START/1 END from the seeded entry (`BADADDR` outside), other attrs from the seeded entry, SEGATTR_NAME/other→0 (use `get_segm_name` for the name). |

Generated bodies: **98** (Forwarded via `shim_generic`/`shim_generic_buf` ×31; Stub trivial ×67; `get_segm_qty`/`getnseg`/`get_segm_by_sel`/`get_next_seg`/`get_prev_seg`/`get_first_seg`/`get_last_seg`/`getseg_ex`/`getnseg_ex` are now Seeded — delegate to the seeded `*_ea` helpers + `getseg()` fake `segment_t`, count = seeded `nsegs`; selectors matched as segment index). First names: `add_segm`, `add_segm_ex`, `del_segm`, `set_segm_name`, `set_segm_class`, `set_segm_addressing`, `set_segm_base`, `set_segm_start` … (full list in Appendix A).

### Bytes — 51 total (Implemented 0, Forwarded 48, Seeded 1, Stub 2)

Reads are Forwarded (`api get_bytes`), incl. `get_16bit/32/64`, `get_octet`, `get_original_*` aliases; writes (`patch_*`/`put_*`/`create_byte/word/dword/qword`) are Forwarded via `api patch_bytes` (1 on host `ok` else 0) — the host applies the bytes to its snapshot, the shim keeps no local copy and no real IDB item is created.

| Export | Status | Mechanism |
|---|---|---|
| `get_bytes` (line 521) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_byte` (line 525) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_word` (line 531) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_dword` (line 538) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_qword` (line 550) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_16bit` (line 1058) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_32bit` (line 1059) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_64bit` (line 1060) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_octet` (line 1061) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_original_byte` (line 1063) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_original_word` (line 1064) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_original_dword` (line 1065) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_original_qword` (line 1066) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_db_byte` (line 1402) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_db_word` (line 1403) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_db_dword` (line 1404) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_db_qword` (line 1405) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_full_byte` (line 1406) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_full_word` (line 1407) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_full_dword` (line 1408) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_full_qword` (line 1409) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_wide_byte` (line 1413) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_wide_word` (line 1418) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_wide_dword` (line 1423) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `get_wide_qword` (line 1429) | Forwarded | Host round-trip `api get_bytes <ea> <size>` (hex reply decoded shim-side, seeded endianness); `get_16bit/32/64`, `get_octet`, `get_original_*` delegate to those helpers. |
| `patch_byte` (line 1479) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `patch_word` (line 1480) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `patch_dword` (line 1481) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `patch_qword` (line 1482) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `patch_bytes` (line 1483) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `put_byte` (line 1485) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `put_word` (line 1486) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `put_dword` (line 1487) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `put_qword` (line 1488) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `put_bytes` (line 1489) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `is_loaded` (line 1490) | Seeded | `is_loaded`: seeded min/max non-zero test only; `ea` argument ignored. |
| `create_byte` (line 1562) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `create_word` (line 3521) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `create_dword` (line 1564) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |
| `create_qword` (line 1565) | Forwarded | Host round-trip `api patch_bytes <ea_hex> <hexbytes>` via `shim_forward_patch_bytes`/`shim_forward_patch_value`/`shim_create_sized` (seeded `db_isbe` order for values; zero bytes for `create_*`); returns 1 on host `ok` else 0. |

Generated bodies: **11** (Forwarded via `shim_generic`/`shim_generic_buf` ×9; Stub trivial ×2). First names: `is_loaded_ea`, `get_byte_size`, `get_word_size`, `get_dword_size`, `get_qword_size`, `get_oword_size`, `get_tbyte_size`, `get_bytes_and_mask`, `get_bytes_with_mask`, `equal_bytes`, `visit_patched_bytes`.

### Xrefs — 63 total (Implemented 0, Forwarded 22, Seeded 8, Stub 33)

First/next cref/dref iteration is Seeded; creation, `xrefblk_t_*`, switch-table and `_ex` spellings are generated bodies (note: `add_cref`/`add_dref` + `_ex` are generated `shim_mutate` bodies forwarding `api mutate`; the host records them in `pending_mutations` and applies cref/dref additions to its session xref table).

| Export | Status | Mechanism |
|---|---|---|
| `get_first_cref_from` (line 464) | Seeded | Iteration over seeded xref table (`cref`: type!=0, `dref`: type==0). |
| `get_next_cref_from` (line 465) | Seeded | Iteration over seeded xref table (`cref`: type!=0, `dref`: type==0). |
| `get_first_cref_to` (line 466) | Seeded | Iteration over seeded xref table (`cref`: type!=0, `dref`: type==0). |
| `get_next_cref_to` (line 467) | Seeded | Iteration over seeded xref table (`cref`: type!=0, `dref`: type==0). |
| `get_first_dref_from` (line 468) | Seeded | Iteration over seeded xref table (`cref`: type!=0, `dref`: type==0). |
| `get_next_dref_from` (line 469) | Seeded | Iteration over seeded xref table (`cref`: type!=0, `dref`: type==0). |
| `get_first_dref_to` (line 470) | Seeded | Iteration over seeded xref table (`cref`: type!=0, `dref`: type==0). |
| `get_next_dref_to` (line 471) | Seeded | Iteration over seeded xref table (`cref`: type!=0, `dref`: type==0). |
| `has_xref` (line 1518) | Stub | Hand trivial direct: returns 0, no host effect. |

Generated bodies: **54** (Forwarded via `shim_generic`/`shim_generic_buf` ×22; Stub trivial ×32). First names: `create_insn_and_xrefs`, `add_cref`, `del_cref`, `add_dref`, `del_dref`, `xrefblk_t_first_from`, `xrefblk_t_next_from`, `xrefblk_t_first_to`, `xrefblk_t_next_to`, `create_switch_xrefs`, `calc_switch_cases`, `get_switch_info`, `del_switch_info`, `get_switch_parent`, `gl_xrefs` … (full list in Appendix A).

### Heads/operands — 106 total (Implemented 0, Forwarded 47, Seeded 0, Stub 59)

Item/head navigation and disassembly text are Forwarded (`insn_len`/`insn_text`/`next_head`/`prev_head`/`get_flags`, incl. `get_data_elsize`, `print_operand`); remaining operand output, `ua_*`/`out_*` and item-creation APIs are generated Stub bodies. `decode_insn` writes only a fabricated 32-byte layout (ea@0, size@8, mnem*@16, ops*@24) — not `insn_t`.

| Export | Status | Mechanism |
|---|---|---|
| `get_item_size` (line 739) | Forwarded | Host round-trip (`api insn_len` / `api insn_text` / `api next_head|prev_head <ea> 1`); see verb table. `decode_insn` fills a fabricated 32-byte layout only; `get_data_elsize` delegates to `get_item_size`. |
| `next_head` (line 765) | Forwarded | Host round-trip (`api insn_len` / `api insn_text` / `api next_head|prev_head <ea> 1`); see verb table. `decode_insn` fills a fabricated 32-byte layout only; `get_data_elsize` delegates to `get_item_size`. |
| `prev_head` (line 770) | Forwarded | Host round-trip (`api insn_len` / `api insn_text` / `api next_head|prev_head <ea> 1`); see verb table. `decode_insn` fills a fabricated 32-byte layout only; `get_data_elsize` delegates to `get_item_size`. |
| `print_insn_mnem` (line 810) | Forwarded | Host round-trip (`api insn_len` / `api insn_text` / `api next_head|prev_head <ea> 1`); see verb table. `decode_insn` fills a fabricated 32-byte layout only; `get_data_elsize` delegates to `get_item_size`. |
| `decode_insn` (line 840) | Forwarded | Host round-trip (`api insn_len` / `api insn_text` / `api next_head|prev_head <ea> 1`); see verb table. `decode_insn` fills a fabricated 32-byte layout only; `get_data_elsize` delegates to `get_item_size`. |
| `get_operand_type` (line 1019) | Forwarded | Host round-trip (`api insn_len` / `api insn_text` / `api next_head|prev_head <ea> 1`); see verb table. `decode_insn` fills a fabricated 32-byte layout only; `get_data_elsize` delegates to `get_item_size`. |
| `get_operand_value` (line 1025) | Forwarded | Host round-trip (`api insn_len` / `api insn_text` / `api next_head|prev_head <ea> 1`); see verb table. `decode_insn` fills a fabricated 32-byte layout only; `get_data_elsize` delegates to `get_item_size`. |
| `print_operand` (line 1036) | Forwarded | Operand n of the forwarded `insn_text`, split at top-level commas by `op_token_at` (no new host verb); copies trimmed operand to buf (≤63 chars + NUL), returns copied length or 0. |
| `get_data_elsize` (line 1067) | Forwarded | Host round-trip (`api insn_len` / `api insn_text` / `api next_head|prev_head <ea> 1`); see verb table. `decode_insn` fills a fabricated 32-byte layout only; `get_data_elsize` delegates to `get_item_size`. |
| `is_code` (line 1509) | Forwarded | `(get_flags(ea) & 2048) != 0` (FF_CODE 0x800; documented approximation, not real IDA item flags). |
| `is_data` (line 1510) | Forwarded | `!is_code(ea) && get_item_size(ea) > 0`; `get_item_size` fallback 4 means this is effectively `!is_code` locally. |
| `is_unknown` (line 1511) | Stub | Trivial stub: constant, `ea`, or `ea±1` return; no host effect. |
| `is_head` (line 1512) | Stub | Trivial stub: constant, `ea`, or `ea±1` return; no host effect. |
| `is_tail` (line 1513) | Stub | Trivial stub: constant, `ea`, or `ea±1` return; no host effect. |
| `is_align` (line 1514) | Stub | Trivial stub: constant, `ea`, or `ea±1` return; no host effect. |
| `get_flags` (line 1494) | Forwarded | Host round-trip `api get_flags <ea>` via `api_roundtrip` -> `ok <dec>`; on any non-ok/unparseable reply falls back to `insn_text` success: 2048 (IDA FF_CODE 0x800) if known, else 0. `get_full_flags` aliases it; `is_code`/`is_data` delegate to it. |
| `get_full_flags` (line 1508) | Forwarded | Alias of `get_flags` (host round-trip `api get_flags`, `insn_text` fallback). |
| `get_item_end` (line 3441) | Forwarded (composite) | Head via `prev_head`/`next_head` host head walk, plus forwarded `get_item_size` (`insn_len`); no local per-byte flag table. |
| `get_item_head` (line 3455) | Forwarded (composite) | `prev_head(ea)`, then `next_head(prev)`; returns `ea` if `next==ea` else `prev`; `prev==BADADDR` → `ea`. |
| `next_addr` (line 3359) | Forwarded | Next head strictly greater than `ea` in the host head table via `head_roundtrip("next_head", ea)` (same walk as `get_item_head`); `BADADDR` at the end / for `BADADDR` input. Limitation: no per-byte flag table in the shim, so tail bytes are skipped. |
| `prev_addr` (line 3363) | Forwarded | Prev head strictly less than `ea` via `head_roundtrip("prev_head", ea)`; `BADADDR` at the start, for `ea==0`, or for `BADADDR` input. Same tail-byte limitation as `next_addr`. |
| `create_insn` (line 1557) | Forwarded | Host round-trip `api patch_bytes` with zero bytes via `shim_forward_zero_bytes` (`create_insn`: `get_item_size(ea)` bytes); returns 1 on host `ok` else 0. No real IDB item is created. |
| `del_items` (line 3508) | Forwarded | Host round-trip `api del_items <ea_hex> <flags_dec>` via `api_roundtrip`; host removes session heads of the item containing `ea`; `n` ignored, `flags` forwarded; 1 on host `ok` (other than `ok 0`), else 0. |
| `create_data` (line 1561) | Forwarded | Host round-trip `api patch_bytes` with zero bytes via `shim_forward_zero_bytes` (`create_insn`: `get_item_size(ea)` bytes); returns 1 on host `ok` else 0. No real IDB item is created. |
| `create_strlit` (line 1566) | Forwarded | Host round-trip `api patch_bytes` with zero bytes via `shim_forward_zero_bytes` (`create_insn`: `get_item_size(ea)` bytes); returns 1 on host `ok` else 0. No real IDB item is created. |
| `create_struct` (line 1567) | Forwarded | Host round-trip `api patch_bytes` with zero bytes via `shim_forward_zero_bytes` (`create_insn`: `get_item_size(ea)` bytes); returns 1 on host `ok` else 0. No real IDB item is created. |
| `create_align` (line 1568) | Forwarded | Host round-trip `api patch_bytes` with zero bytes via `shim_forward_zero_bytes` (`create_insn`: `get_item_size(ea)` bytes); returns 1 on host `ok` else 0. No real IDB item is created. |

Generated bodies: **79** (Forwarded via `shim_generic`/`shim_generic_buf` ×27; Stub trivial ×52) (`print_operand` is now a direct Forwarded export, above). First names: `get_item_flag`, `get_item_refinfo`, `ua_mnem`, `ua_outop`, `out_insn`, `out_mnem`, `out_one_operand`, `out_imm`, `out_register`, `out_symbol`, `out_value`, `construct_macro`, `decode_prev_insn`, `decode_preceding_insn`, `can_decode` … (full list in Appendix A).

### Comments — 20 total (Implemented 0, Forwarded 10, Seeded 0, Stub 10)

`get_cmt`/`set_cmt` are Forwarded (`get_func_cmt[_ea]` delegate to `get_cmt`); repeatable/segment comment spellings are stubs.

| Export | Status | Mechanism |
|---|---|---|
| `get_cmt` (line 583) | Forwarded | Host round-trip `api get_cmt <ea>` / `api set_cmt <ea> <rpt> <text...>`; `rpt` ignored on read; `get_func_cmt[_ea]` delegate to `get_cmt`. |
| `set_cmt` (line 715) | Forwarded | Host round-trip `api get_cmt <ea>` / `api set_cmt <ea> <rpt> <text...>`; `rpt` ignored on read; `get_func_cmt[_ea]` delegate to `get_cmt`. |
| `get_func_cmt` (line 1072) | Forwarded | Host round-trip `api get_cmt <ea>` / `api set_cmt <ea> <rpt> <text...>`; `rpt` ignored on read; `get_func_cmt[_ea]` delegate to `get_cmt`. |
| `get_func_cmt_ea` (line 1076) | Forwarded | Host round-trip `api get_cmt <ea>` / `api set_cmt <ea> <rpt> <text...>`; `rpt` ignored on read; `get_func_cmt[_ea]` delegate to `get_cmt`. |
| `has_cmt` (line 1517) | Stub | Hand trivial direct: returns 0, no host effect. |

Generated bodies: **15** (Forwarded via `shim_generic`/`shim_generic_buf` ×6; Stub trivial ×9). First names: `append_cmt`, `get_cmt_ea`, `set_func_cmt`, `del_func_cmt`, `get_any_cmt`, `get_member_cmt`, `set_member_cmt`, `remove_func_tail_cmt`, `append_func_tail_cmt`, `set_func_cmt_rpt`, `get_func_cmt_rpt`, `get_bmask_cmt`, `set_bmask_cmt`, `get_predef_insn_cmt`, `set_func_cmt_ea`.

### UI/ask — 101 total (Implemented 0, Forwarded 25, Seeded 1, Stub 75)

`ask_yn`/`ask_str`/`jumpto` Forwarded (prompt/question dropped; `jumpto` seg arg ignored); `get_screen_ea` Seeded from `cursor`. Choosers, widgets, actions, menus and wait-box APIs are generated bodies.

| Export | Status | Mechanism |
|---|---|---|
| `ask_yn` (line 562) | Forwarded | Host round-trip `api ask_yn <def>` / `api ask_str`; question/prompt text is NOT forwarded (see caveats). |
| `ask_str` (line 575) | Forwarded | Host round-trip `api ask_yn <def>` / `api ask_str`; question/prompt text is NOT forwarded (see caveats). |
| `get_screen_ea` (line 2713) | Seeded | Returns seeded `cursor` EA, else `BADADDR`. |
| `jumpto` (line 2724) | Forwarded | Host round-trip `api jumpto <ea>` via `api_roundtrip`; seg argument ignored; returns 1 on `ok`, else 0. |

Generated bodies: **97** (Forwarded via `shim_generic`/`shim_generic_buf` ×22; Stub trivial ×75). First names: `get_current_viewer`, `jumpto`, `ask_long`, `ask_addr`, `ask_buttons`, `open_chooser`, `close_chooser`, `get_chooser_obj`, `choose_choose`, `choose_refresh`, `choose_close`, `get_current_widget`, `get_widget_type`, `close_widget`, `activate_widget` … (full list in Appendix A).

### Typeinf — 325 total (Implemented 5, Forwarded 106, Seeded 1, Stub 213)

Hand directs: `print_type` (Seeded), the in-memory til registry (`new_til`/`get_til_by_name`/`get_til_name`/`load_til`/`free_til`, Implemented), and `dstr_tinfo`/`tinfo_errstr` (local, seeded cursor symbol / last til name). Everything else is generated bodies (`shim_generic`/`shim_mutate` or local table helpers): `tinfo_t_*`, named/numbered types, `parse_decl(s)`, enum/struc accessors, and flat `tinfo_*`/`til`/`argloc` helpers.

| Export | Status | Mechanism |
|---|---|---|
| `print_type` (line 4059) | Seeded | Copies the seeded name at ea (via `decompilationcraft_get_name`, as-is, no demangling) to buf; returns copied length, or 0 with buf="" when ea has no seeded name. |
| `new_til` (line 4114) | Implemented | In-memory til registry (static slot array, no .til file read/written, dies with process): always takes a fresh slot (`way` ignored); returns pointer to slot {name[64], in_use}. |
| `get_til_by_name` (line 4118) | Implemented | In-memory til registry: first live slot with that name, or NULL. |
| `get_til_name` (line 4121) | Implemented | In-memory til registry: copies slot name into caller buf (assumed ≥64 bytes; shim buffer convention), returns copied length or 0. |
| `load_til` (line 4130) | Implemented | In-memory til registry: get-or-create by name (`flags` ignored); returns slot pointer. |
| `free_til` (line 4142) | Implemented | In-memory til registry: clears slot name/in-use; returns 0. |
| `dstr_tinfo` (line 5928) | Implemented (local) | No type library in the shim: returns the seeded name at cursor, else the last til name created in the shim registry (self-contained; copied into a static buffer). |
| `tinfo_errstr` (line 6335) | Implemented (local) | No type library in the shim: returns the last til name created in the shim registry, else the seeded name at cursor (static buffer). |


Generated bodies: **317** (Forwarded via `shim_generic`/`shim_generic_buf` ×106; Stub trivial ×211), plus 2 Stub directs (`dstr_tinfo`/`tinfo_errstr`) in the table above. First names: `get_tinfo`, `set_tinfo`, `del_tinfo`, `apply_callee_tinfo`, `guess_tinfo`, `get_op_tinfo`, `set_op_tinfo`, `parse_decl`, `parse_decls`, `print_tinfo`, `get_named_type`, `get_named_type64`, `set_named_type`, `set_named_type64`, `del_named_type` … (full list in Appendix A).

### Graph — 6 total (Implemented 0, Forwarded 0, Seeded 0, Stub 6)

No hand-written exports. Generated bodies only, all Stub trivial (`create_graph_viewer`, `gen_flow_graph`, call charts, …).

Generated bodies: **6** (Forwarded via `shim_generic`/`shim_generic_buf` ×0; Stub trivial ×6). First names: `create_graph_viewer`, `viewer_get_gli`, `gen_flow_graph`, `gen_simple_call_chart`, `gen_complex_call_chart`, `new_graph_viewer`.

### Netnode — 28 total (Implemented 23, Forwarded 0, Seeded 0, Stub 5)

No hand-written exports. Generated-section bodies: 23 `netnode_*` flat resolvers are Implemented over an in-memory static (node,tag) table (`shim_netnode_*`, lost at exit, nothing forwarded/persisted); `netnode_start`/`end`/`index`/`valobj` keep the trivial 0 default and `netnode_new` returns `NULL` (Stub x5).

Generated bodies: **28** (Implemented in-memory `netnode_*` ×23; Stub trivial ×5: `netnode_start`, `netnode_end`, `netnode_index`, `netnode_valobj`, `netnode_new`). First names: `netnode_exist`, `netnode_create`, `netnode_kill`, `netnode_start`, `netnode_end`, `netnode_index`, `netnode_altval`, `netnode_altset`, `netnode_altdel`, `netnode_supval`, `netnode_supset`, `netnode_supdel`, `netnode_supstr`, `netnode_hashval`, `netnode_hashset` … (full list in Appendix A).

### Debugger — 41 total (Implemented 0, Forwarded 9, Seeded 0, Stub 32)

No hand-written exports. Generated bodies only (process/breakpoint/register/debug-memory APIs); nothing attaches to or controls any process.

Generated bodies: **41** (Forwarded via `shim_generic`/`shim_generic_buf` ×9; Stub trivial ×32). First names: `dbg`, `request_step_into`, `request_step_over`, `request_run_to`, `request_continue_process`, `request_suspend_process`, `request_exit_process`, `request_detach_process`, `run_to`, `wait_for_next_event`, `get_process_state`, `get_reg_val`, `set_reg_val`, `add_bpt`, `del_bpt` … (full list in Appendix A).

### Hex-Rays — 81 total (Implemented 9, Forwarded 9, Seeded 0, Stub 63)

`decompile`/`decompile_func` and the SDK 9.x overloads are Forwarded via `api decompile_text` and return a real-layout IDA 9.5 `cfunc_t` shell built by `shim_build_cfunc` (8 rotating slots; per-line `sv`/ctree stubs; `mba` from `gen_microcode`, which builds real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` from host `api microcode` wire text with a synthetic `m_nop` fallback). Callback installers/remover are Implemented as store/clear (return 1, `void*` pair stashed/cleared) — the stored callback is invoked from the host `decompile` command and from the `decompile()` export via `shim_fire_decompile_events`, using the verified MS x64 variadic call shape `cb(ud, event, ...)` with real `hexrays_event_t` ids (13 `hxe_print_func` → `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` → `(cfunc*)`, 109 `hxe_text_ready` → `(vdui_t*)`, 11 `hxe_interr` → `(errcode)` on failure/no-lines), fired in order and threading each replacement; the `cfunc_t` is the real-layout shell, while the `vc_printer_t`/`vdui_t` helper arguments are fabricated. `init_hexrays_plugin`/`term_hexrays_plugin`/`get_hexdsp_ptr`/`get_hexdsp` are Implemented hand directs; `get_hexdsp` dispatches 16 SDK 9.5 `hexcall_t` codes (129/130/199/200/201/202/435/436/560/566/567/568/574/575/656/657; see the `get_hexdsp_ptr` row). All other Hex-Rays surface (`vdui_t_*`, `cfunc_t_*`, `mba_t_*`, microcode filters, …) is generated bodies (see summary below).

| Export | Status | Mechanism |
|---|---|---|
| `decompile` (line 1314) | Forwarded | `api decompile_text <ea>` (direct `printf`/`read_line`, not `api_roundtrip`): `ok <nlines>` + raw lines; returns a real-layout IDA 9.5 `cfunc_t` shell built by `shim_build_cfunc` (8 rotating slots; per-line `sv`/ctree stubs, `mba` from `gen_microcode`). |
| `decompile_func` (line 1362) | Forwarded | `api decompile_text <ea>` (direct `printf`/`read_line`, not `api_roundtrip`): `ok <nlines>` + raw lines; returns a real-layout IDA 9.5 `cfunc_t` shell built by `shim_build_cfunc` (8 rotating slots; per-line `sv`/ctree stubs, `mba` from `gen_microcode`). |
| `install_hexrays_callback` (line 1381) | Implemented | Stores `(callback, user_data)` via `store_decompile_callback`, returns 1 (`remove_hexrays_callback` clears the pair on match, else 0). The installer itself only stores; the stored callback is invoked from the host `decompile` command and the `decompile()` export (`invoke_decompile_callback`/`shim_fire_decompile_events`), via the verified MS x64 variadic shape `cb(ud, event, ...)` with real `hexrays_event_t` ids (13 `hxe_print_func` with `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` with `(cfunc*)`, 109 `hxe_text_ready` with `(vdui_t*)`, 11 `hxe_interr` with `(errcode)`); it fires print_func→func_printed→text_ready on the real-layout `cfunc_t` shell, and a nonzero return or edited `cfunc->sv` lines replaces the echoed lines. |
| `install_decompile_callback` (line 1382) | Implemented | Stores `(callback, user_data)` via `store_decompile_callback`, returns 1 (`remove_hexrays_callback` clears the pair on match, else 0). The installer itself only stores; the stored callback is invoked from the host `decompile` command and the `decompile()` export (`invoke_decompile_callback`/`shim_fire_decompile_events`), via the verified MS x64 variadic shape `cb(ud, event, ...)` with real `hexrays_event_t` ids (13 `hxe_print_func` with `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` with `(cfunc*)`, 109 `hxe_text_ready` with `(vdui_t*)`, 11 `hxe_interr` with `(errcode)`); it fires print_func→func_printed→text_ready on the real-layout `cfunc_t` shell, and a nonzero return or edited `cfunc->sv` lines replaces the echoed lines. |
| `register_decompile_callback` (line 1383) | Implemented | Stores `(callback, user_data)` via `store_decompile_callback`, returns 1 (`remove_hexrays_callback` clears the pair on match, else 0). The installer itself only stores; the stored callback is invoked from the host `decompile` command and the `decompile()` export (`invoke_decompile_callback`/`shim_fire_decompile_events`), via the verified MS x64 variadic shape `cb(ud, event, ...)` with real `hexrays_event_t` ids (13 `hxe_print_func` with `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` with `(cfunc*)`, 109 `hxe_text_ready` with `(vdui_t*)`, 11 `hxe_interr` with `(errcode)`); it fires print_func→func_printed→text_ready on the real-layout `cfunc_t` shell, and a nonzero return or edited `cfunc->sv` lines replaces the echoed lines. |
| `add_decompiler_callback` (line 1384) | Implemented | Stores `(callback, user_data)` via `store_decompile_callback`, returns 1 (`remove_hexrays_callback` clears the pair on match, else 0). The installer itself only stores; the stored callback is invoked from the host `decompile` command and the `decompile()` export (`invoke_decompile_callback`/`shim_fire_decompile_events`), via the verified MS x64 variadic shape `cb(ud, event, ...)` with real `hexrays_event_t` ids (13 `hxe_print_func` with `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` with `(cfunc*)`, 109 `hxe_text_ready` with `(vdui_t*)`, 11 `hxe_interr` with `(errcode)`); it fires print_func→func_printed→text_ready on the real-layout `cfunc_t` shell, and a nonzero return or edited `cfunc->sv` lines replaces the echoed lines. |
| `hook_decompiler_callback` (line 1385) | Implemented | Stores `(callback, user_data)` via `store_decompile_callback`, returns 1 (`remove_hexrays_callback` clears the pair on match, else 0). The installer itself only stores; the stored callback is invoked from the host `decompile` command and the `decompile()` export (`invoke_decompile_callback`/`shim_fire_decompile_events`), via the verified MS x64 variadic shape `cb(ud, event, ...)` with real `hexrays_event_t` ids (13 `hxe_print_func` with `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` with `(cfunc*)`, 109 `hxe_text_ready` with `(vdui_t*)`, 11 `hxe_interr` with `(errcode)`); it fires print_func→func_printed→text_ready on the real-layout `cfunc_t` shell, and a nonzero return or edited `cfunc->sv` lines replaces the echoed lines. |
| `remove_hexrays_callback` (line 7201) | Implemented | Removes the stored pair on callback match (else 0). Invocation of the stored callback happens from the host `decompile` command and the `decompile()` export (`shim_fire_decompile_events`), not in this export. |
| `init_hexrays_plugin` (line 4956) | Implemented | Returns 1 so Hex-Rays plugins activate (plugin/verbose arguments ignored). |
| `term_hexrays_plugin` (line 4961) | Implemented | Returns 0; clears no stored state (callback removal is `remove_hexrays_callback`). |
| `get_hexdsp_ptr` (line 7089) | Implemented | Returns the `shim_hexdsp` dispatcher function pointer (same as `get_hexdsp`; SDK 9.5 `hexcall_t` codes 129/130/199/200/201/202/435/436/560/566/567/568/574/575/656/657 wired, others NULL + `hexdsp-unknown` log). Code 199 is `hx_install_microcode_filter` (hexrays.hpp:9622): single stored-filter slot, returns 1/0, never invoked (host-fabricated microcode). Code 200 is `hx_udc_filter_t_cleanup` (hexrays.hpp:9623): clears a matching stored-filter slot only — the `this->udc` type-info clear is not modeled (SDK unregisters via 199 before destruction). Code 201 is `hx_udc_filter_t_init` (hexrays.hpp:9624): returns 0, the `decl` parse into `udc` is not modeled, so the SDK sample's `!ok` branch self-disables the filter. Code 202 is `hx_udc_filter_t_apply` (hexrays.hpp:9625): returns `MERR_INSN` (-2, fall back to standard generation) rather than `MERR_OK`; `match()`/`convert_to_user_call` on a parsed `udc` is not modeled. |

Generated bodies: **70** (Forwarded via `shim_generic`/`shim_generic_buf` ×7; Stub trivial ×63) (`init_hexrays_plugin`/`term_hexrays_plugin` are now direct Implemented exports, above). First names: `get_widget_vdui`, `init_hexrays_plugin`, `term_hexrays_plugin`, `decompile_many`, `clear_cached_cfuncs`, `get_hexrays_version`, `open_pseudocode`, `close_pseudocode`, `get_widget_vdui_compat`, `vdui_t_get_cfunc`, `vdui_t_refresh_view`, `vdui_t_refresh_ctext`, `vdui_t_switch_to`, `vdui_t_get_current_item`, `install_microcode_filter` … (full list in Appendix A).

### Other — 448 total (Implemented 13, Forwarded 150, Seeded 1, Stub 284)

Residual surface so totals reconcile: search (`find_*`, `bin_search`), listing/tags/source files, loader/file/plugin management, processor (`get_ph`, register names), auto-analysis, entry/fixup/frame/import, registry (`reg_*`, `idadir`), and `q*` memory/string utilities. One hand-written direct: `find_bytes` (Forwarded, table below); the rest are generated bodies.

| Export | Status | Mechanism |
|---|---|---|
| `find_bytes` (line 4334) | Forwarded | Host round-trip `api search_bytes <ea> <hexbytes>` -> `ok <addr_hex|BADADDR>` via `api_roundtrip`; `BADADDR` on empty pattern/no reply. `find_binary`/`search_binary` now parse the IDA text pattern shim-side and forward `api search_bytes_mask` (`shim_search_binary`, line 4424); `find_text`/`find_code`/etc. are generated `shim_generic` bodies. |


Generated bodies: **442** (Forwarded via `shim_generic`/`shim_generic_buf` ×149; Implemented local ×13: `tag_remove`, `tag_strlen`, `tag_skipcodes`, `tag_advance`, `qstrlen`, `qstrcmp`, `qstricmp`, `is_idaq`, `qmemcpy`, `qmemset`, `qmemmove`, `qstpncpy`, `qvsnprintf`; Seeded local ×1: `is_mapped` via `is_loaded`; Stub trivial ×284), plus `find_bytes` Forwarded direct above. `next_not_tail`/`prev_not_tail` are Forwarded directs over the host head table. Counts recomputed 2027-01-01 for the touched items only (this batch: the 5 `qmem*`/`qvsnprintf` Implemented computes above); other groups still describe the older snapshot. First names: `set_tail_owner`, `plan_to_apply_idasgn`, `apply_idasgn_to`, `take_memory_snapshot`, `is_miniidb`, `rebase_program`, `has_external_refs`, `find_unknown`, `find_defined`, `find_code`, `find_data`, `find_imm`, `find_text`, `find_binary`, `find_reg_access` … (full list in Appendix A).

## 7. Missing / not exported

`/tmp/opencode/ida-api-gaps.txt` **was present** at generation (735 lines, md5 `de01b515a1c4cf2a9c862397953a4152`; ephemeral scratch, **not present in the tree now**): an SDK-vs-`ida64.def` audit (851 declarations over 11 headers, free-function exact match). Summary as recorded there:

- Present in ida64.def (exact match): 316 of 850 (37.2%)
- MISSING from ida64.def: 534
- TOTAL unique SDK function names: 850
- CORE  tier: 281 missing (504 total in sample, 223 present), of which get_/set_: 121
- MID   tier: 253 missing (346 total in sample, 93 present)
- LOW   tier: 0 missing (0 total in sample, 0 present)

| Header (gaps audit) | Decls | Unique | Present in `.def` | Missing |
|---|---:|---:|---:|---:|
| `bytes.hpp` | 170 | 170 | 61 | 109 |
| `funcs.hpp` | 134 | 134 | 44 | 90 |
| `segment.hpp` | 95 | 95 | 48 | 47 |
| `name.hpp` | 48 | 48 | 33 | 15 |
| `xref.hpp` | 30 | 30 | 25 | 5 |
| `ua.hpp` | 27 | 27 | 12 | 15 |
| `hexrays.hpp` | 84 | 83 | 9 | 74 |
| `loader.hpp` | 48 | 48 | 26 | 22 |
| `idp.hpp` | 22 | 22 | 13 | 9 |
| `typeinf.hpp` | 171 | 171 | 32 | 139 |
| `auto.hpp` | 22 | 22 | 13 | 9 |

Full tiered missing list (534 distinct `name [header]` entries parsed) was in that file (ephemeral scratch, not present now) — do not duplicate it here. Note it was measured against `ida64.def`, not `shim.c`: names below that are already in `shim.c` but absent from the `.def` are counted missing there yet exported by the source. That audit was measured against an earlier `.def`; the current `.def` reconciliation below supersedes its present/missing counts, while the gaps file itself is unchanged.

Overlap — in `shim.c`, absent from `.def`, **and** on the gaps missing list (0 at this snapshot): — none. Every shim export is now in `ida64.def` (see below); the gaps-file list predates that regeneration.

`tools/wine-ida-shim/ida64.def` lists 1787 exports (1789 lines total including `LIBRARY`/`EXPORTS`). Against the 1787 shim exports above:

- In `shim.c` but **not** in `ida64.def` (0): — none.
- In `ida64.def` but **not** in `shim.c` (0): — none.

The `.def` is a build-side list and is not counted in the grep totals; at this snapshot it matches `shim.c` exactly, so there is no export-list drift. Known uncovered surface (from the shim's own header comments, not from the gaps file): IDA 9 `qstring*` overloads of `get_name`/`get_func_name`/`get_cmt` (classic `char*` forms only); real `insn_t`/`func_t`/`segment_t` ABIs (fabricated layouts only); the `cfunc_t` passed to callbacks is a real-layout IDA 9.5 shell built by `shim_build_cfunc` with per-line ctree stubs, while the `vc_printer_t`/`vdui_t` callback helper arguments are fabricated (callbacks still get real `hexrays_event_t` ids 13/14/109/11 through the MS x64 variadic call shape); host support for the `generic` verb (a host without it answers bare `ok`/nothing and generated bodies fall back to their default returns). `find_binary`/`search_binary` now parse the IDA pattern shim-side and forward `api search_bytes_mask`; `find_bytes` forwards `api search_bytes`. Hex-Rays callbacks ARE invoked, from the host `decompile` command and the `decompile()` export (`invoke_decompile_callback`/`shim_fire_decompile_events`), not by the installer exports themselves. Modern `plugmod_t` plugins are dispatched in `main` (see Caveats); the exported `plugin_t_*` symbols are generated `shim_generic` bodies (`api generic`, host replies `ok 0`).

## Caveats (load-bearing)

- **Import resolution with host-forwarded behavior, not emulation.** Generated bodies take four `unsigned long long` arguments (buffer-first generic bodies take a `char *` first argument) for link compatibility; on x64 MS ABI any further caller arguments sit in registers/stack and are ignored. Current body shapes are 1056 `shim_generic`, 72 `shim_generic_buf`, 369 `shim_mutate`, and ~290 local/direct bodies (0 `STUB_` macros). Generic bodies forward `api generic` and fall back to their documented default on a host miss/bare `ok`; 522 of the 1128 generic-forwarded names match no host `generic_reply` family and receive bare `ok 0`. Mutate bodies forward `api mutate`; the host records every request in `pending_mutations` and applies clear rename/comment/func/seg-range/xref semantics. `netnode_*` bodies compute over a shim-local table; the remaining safe-default local directs include the three headless graph viewer creators (return `NULL`).
- **Byte/item writes go to the host snapshot only.** `patch_*`/`put_*` hand directs forward `api patch_bytes` (values in seeded `db_isbe` order), and `create_*` directs forward the same verb with zero bytes (`create_insn` zeroes `get_item_size(ea)` bytes) — no real IDB item is created and the shim keeps no local copy. `del_items` forwards `api del_items <ea_hex> <flags_dec>` (host removes session heads of the item containing `ea`; `n` ignored). Generated `set_*`/`add_*`/`del_*` and other write-shaped bodies (369) call `shim_mutate` → `api mutate <name> <a1> <a2> <a3> [<text>]`; the host records every request in `pending_mutations` and applies clear rename/comment/func-segment-range/xref semantics to its session tables — many are recorded only without a state effect. 522 of the 1128 generic-forwarded names match no `generic_reply` family and get bare `ok 0` (verified against `wine.rs::generic_reply`). The other host write-backs are the hand `set_name`/`set_cmt` forwards and, in the host `decompile` handler/`decompile()` export, callback-modified decompile lines echoed to the host. (`set_segment_name` remains a local exception: a rename of the seeded segment entry only. `netnode_*` state is shim-local only, lost at exit.)
- **Plugmod dispatch lives in `main`, not in the exports.** A `plugin_t.init()` return >0x10000 is stored as a `plugmod_t` object; `detect_plugmod_abi` distinguishes MSVC vs Itanium vtables and `plugmod_run`/`plugmod_term` dispatch vtbl slots with legacy `run`/`term` fallback (NULL/2 = keep with no object, -1/0xffffffff = unload). The exported `plugin_t_*` symbols are generated `shim_generic` bodies (`api generic`, host replies `ok 0`), not IDA lifecycle behaviour.
- **Decompile callbacks use the verified variadic event convention.** The host `decompile` command and the `decompile()` export call `invoke_decompile_callback`/`shim_fire_decompile_events`. The stored callback is invoked through the MS x64 variadic shape `cb(ud, event, ...)` (the callee's `va_start`/`va_arg` after `(ud, event)` reads r8/r9/stack under MSVC and MinGW x64), with real `hexrays_event_t` ids from `hexrays.hpp`: 13 `hxe_print_func` with `(cfunc*, vc_printer*)`, 14 `hxe_func_printed` with `(cfunc*)`, 109 `hxe_text_ready` with `(vdui_t*)` (fired in that order on success, threading any replacement into the next), and 11 `hxe_interr` with `(errcode)` on failure/no-lines (no HT_* failure event exists). `cfunc` is a real-layout IDA 9.5 `cfunc_t` shell built by `shim_build_cfunc` from the text lines (8 rotating slots; per-line `sv` lines and ctree stubs; `mba` from `gen_microcode`); `vc_printer_t`/`vdui_t` are fabricated fixed-size helpers (the `vdui_t` exposes `cfunc` at offset 32 on the x64 host). A nonzero return or edited `cfunc->sv` lines replaces the echoed host lines; otherwise (or with no callback) they echo unchanged. The installer/remover exports themselves only store/clear the pair.
- **Prompt/question text is dropped** in `ask_yn`/`ask_str`: the host receives only the default answer / bare `api ask_str`.
- **Flags are ignored** in `set_name(_ex)`/`set_func_name`, `rpt` in `get_cmt`, and the bound in `next_head`/`prev_head`; `get_item_size` falls back to 4 when `insn_len` fails.
- **Fake structs are single reused buffers**: `get_func`/`getseg`/`get_segm_by_name` overwrite the previous result; fields beyond the documented offsets are zero/wrong. `decompile`/`decompile_func` now return a real-layout IDA 9.5 `cfunc_t` shell (8 rotating slots; `sv`/ctree content is synthesized per host line, not a recovered ctree; older 16 KiB joined-text cap applies). `gen_microcode` builds real-layout `mba_t`/`mblock_t`/`minsn_t`/`mop_t` from host `api microcode` wire text (synthetic `m_nop` fallback); `get_hexdsp`/`get_hexdsp_ptr` return the `shim_hexdsp` dispatcher (16 SDK 9.5 `hexcall_t` codes).
- **`is_loaded(ea)` is seeded segment containment** (uses `ea`); `get_item_head(ea)`/`get_item_end(ea)` are composite host head walks (`prev_head`/`next_head` plus `insn_len`), and `next_addr`/`prev_addr` forward `api next_head`/`prev_head` head walks (no per-byte tail flag table, so tail bytes are skipped).
- `tools/wine-ida-shim/ida_api_coverage.md` and `docs/IDA_PLUGIN_COMPAT.md` carry the same snapshot totals (1787 exports, 0 `STUB_`, md5 above); where any summary disagrees with §Snapshot, the grep counts here win.

## Appendix A — every generated-body export, by group (historical 13441-line snapshot)

Historical roster only (13441 lines, md5 `6305b711633f71a62724b1af02788ca5`): the per-group lists and "Stub" labels below predate the current 15345-line source and its body-shape split (current: 1056 `shim_generic`, 72 `shim_generic_buf`, 369 `shim_mutate`, 290 local/direct; 0 `STUB_` macros) and are not per-name current status. In the historical snapshot, reproduce with `grep -n shim_generic tools/wine-ida-shim/shim.c`; bodies labelled Stub were then-generated trivial bodies, which no longer exist in the current source. Hand-written directs are not listed here (see group sections above).

### Logging (8: Forwarded-generic 0, Stub 8)

Stub:

`msg_clear`, `say_line`, `warning_auto`, `nomem`, `vwarning`, `vinfo`, `info_auto`, `qsnprintf_ascii`


### INF (71: Forwarded-generic 10, Stub 61)

Forwarded (generic):

`get_imagebase`, `get_inf_version`, `get_imagebase_addr`, `is_32bit`, `is_64bit`, `is_be`,
`get_inf_structure`, `get_min_ea`, `get_max_ea`, `get_inf_structure_size`

Stub:

`inf_is_32bit`, `inf_is_64bit_exactly`, `inf_is_be`, `inf_is_dll`, `inf_get_min_ea`, `inf_get_max_ea`,
`inf_get_start_ip`, `inf_get_start_ea`, `inf_get_imagebase`, `inf_get_procname`, `inf_get_genflags`,
`inf_get_lflags`, `inf_get_appname`, `inf_set_appname`, `inf_get_version`, `getinf`, `setinf`, `getinf_buf`,
`inf_get_abi_name`, `inf_get_baseaddr`, `inf_get_cc_id`, `inf_get_cc_size_i`, `inf_get_cc_size_b`,
`inf_get_cc_size_e`, `inf_get_strtype`, `inf_get_privrange_start_ea`, `inf_get_privrange_end_ea`,
`inf_get_af`, `inf_get_af2`, `inf_get_asmtype`, `inf_get_demnames`, `inf_get_filetype`, `inf_get_lflags_ex`,
`inf_get_stt`, `inf_get_specsegs`, `inf_is_64bit`, `inf_is_32bit_exactly`, `inf_is_wide_high_byte_first`,
`inf_is_graph_view`, `inf_is_snapshot`, `inf_is_kernel_mode`, `inf_like_binary`, `inf_should_create_stkvars`,
`inf_should_trace_sp`, `inf_use_allasm`, `inf_show_xref_fncoff`, `inf_show_xref_func`, `inf_show_xref_seg`,
`inf_show_xref_tmarks`, `inf_show_xref_valstr`, `inf_show_basic_blocks`, `inf_show_comments`,
`inf_show_repeatables`, `inf_show_auto`, `inf_show_defines`, `inf_show_suspicious`, `inf_show_line_pref`,
`inf_is_auto_enabled`, `inf_set_auto_enabled`, `insn_t_is_64bit`, `inf_get_main_ea`


### Names (80: Forwarded-generic 44, Stub 36)

Forwarded (generic):

`get_name_value`, `get_name_base_ea`, `get_next_name_ea`, `get_prev_name_ea`, `get_name_color`,
`is_public_name`, `get_debug_name`, `get_debug_name_ea`, `get_file_type_name`, `get_root_filename`,
`get_idp_name`, `get_reg_name`, `get_idainfo_by_type_name`, `get_processor_name`, `get_root_filename_len`,
`get_entry_name`, `get_import_module_name`, `get_root_filename_cstr`, `get_member_name`, `get_colored_name`,
`get_short_name`, `get_long_name`, `get_demangled_name`, `get_colored_demangled_name`,
`get_colored_long_name`, `get_colored_short_name`, `is_valid_name`, `is_ident`, `is_visible_name`, `is_uname`,
`get_debug_name_ea_r`, `get_visible_name`, `get_ea_name_ea`, `is_name_defined_locally`, `is_in_nlist`,
`get_short_name_bad`, `get_ids_filename`, `get_bmask_name`, `get_debug_names`, `get_name_expr`,
`get_nice_colored_name`, `is_name_defined_locally_ea`, `is_valid_typename`, `is_weak_name`

Stub:

`force_name`, `del_global_name`, `set_name_color`, `make_name_public`, `make_name_non_public`,
`make_name_weak`, `make_name_non_weak`, `hide_name`, `show_name`, `parse_reg_name`, `rename_entry`,
`build_stkvar_name`, `set_root_filename`, `set_member_name`, `demangle_name`, `demangle`, `cleanup_name`,
`validate_name`, `extract_name`, `hide_strlit_name`, `show_strlit_name`, `set_debug_name`, `del_debug_name`,
`del_debug_names`, `add_dummy_name`, `set_dummy_name`, `make_name_auto`, `make_name_user`,
`reorder_dummy_names`, `rename_frame_member`, `calc_c_cpp_name`, `set_bmask_name`, `set_debug_names`,
`dummy_name_ea`, `make_listing_name`, `rebuild_nlist`


### Funcs (132: Forwarded-generic 53, Stub 79)

Forwarded (generic):

`get_func_chunk`, `get_next_func`, `get_prev_func`, `get_func_qty`, `get_func_num`, `is_func_entry`,
`is_func_tail`, `get_func_ranges`, `get_func_bitmap`, `get_fchunk`, `get_fchunk_num`, `get_fchunk_qty`,
`get_fchunk_referer`, `get_func_name_by_frame`, `get_func_name_if_jumpfunc`, `is_same_func`, `is_func_locked`,
`get_func_ranges_qty`, `get_func_range`, `get_prev_func_addr`, `get_next_func_addr`, `is_same_func_ea`,
`is_visible_func`, `is_finally_visible_func`, `get_func_chunknum`, `get_func_bitness`, `get_func_bits_u16`,
`is_funcarg_off`, `get_func_by_frame`, `is_funcarg`, `get_next_func_addr_ptr`, `get_func_ex`,
`get_fchunk_info`, `get_func_bitness_ea`, `get_func_chunknum_ea`, `get_func_entry_info`,
`get_func_entry_info_by_num`, `get_func_ranges_ea`, `get_func_regarg`, `get_func_regarg_qty`,
`get_func_regargs`, `get_func_tail_info`, `get_func_tail_qty`, `get_func_tails`, `get_next_fchunk`,
`get_next_fchunk_ea`, `get_next_fchunk_info`, `get_prev_fchunk`, `get_prev_fchunk_ea`, `get_prev_fchunk_info`,
`is_func_locked_ea`, `is_function_tail`, `is_same_fchunk`

Stub:

`add_func`, `del_func`, `set_func_start`, `set_func_end`, `reanalyze_function`, `update_func`, `getn_func`,
`func_contains`, `calc_thunk_func_target`, `append_func_tail`, `remove_func_tail`, `func_tail_iterator_set`,
`func_parent_iterator_set`, `func_does_return`, `set_noret_insn`, `read_regargs`, `add_regarg`,
`find_not_func`, `choose_func`, `lock_func_range`, `unlock_func_range`, `set_func_attr`, `set_func_flags`,
`find_func_bounds`, `add_func_ex`, `func_parent_iterator_set_ea`, `func_tail_iterator_set_ea`,
`func_tail_iterator_set_func`, `func_parent_iterator_set_func`, `set_visible_func`, `set_func_end_ea`,
`free_regarg`, `func_contains_addr`, `func_does_return_ex`, `reanalyze_noret_flag`,
`set_func_name_if_jumpfunc`, `find_func_end`, `func_t_new`, `set_func_entry_info`, `set_func_flag`,
`set_function_name_if_jumpfunc`, `set_visible_func_ea`, `add_func_regarg`, `add_function_ex`,
`calc_thunk_function_target`, `find_function_bounds`, `append_func_tail_ea`,
`func_item_iterator_decode_preceding_insn`, `func_item_iterator_decode_prev_insn`, `func_item_iterator_next`,
`func_item_iterator_prev`, `func_item_iterator_succ`, `function_item_iterator_decode_preceding_insn`,
`function_item_iterator_decode_prev_insn`, `function_item_iterator_next`, `function_item_iterator_prev`,
`function_item_iterator_succ`, `function_parent_iterator_first`, `function_parent_iterator_last`,
`function_parent_iterator_next`, `function_parent_iterator_parent`, `function_parent_iterator_prev`,
`function_parent_iterator_set`, `function_tail_iterator_chunk`, `function_tail_iterator_first`,
`function_tail_iterator_last`, `function_tail_iterator_main`, `function_tail_iterator_next`,
`function_tail_iterator_prev`, `function_tail_iterator_set`, `function_tail_iterator_set_ea`,
`function_tail_iterator_set_range`, `iterate_func_chunks`, `iterate_func_chunks_ea`, `lock_func_range_ea`,
`reanalyze_function_ea`, `regarg_t__compare`, `remove_func_tail_ea`, `try_to_add_libfunc`


### Segments (107: Forwarded-generic 40, Stub 67)

Forwarded (generic):

`get_segm_qty`, `get_segm_by_sel`, `get_next_seg`, `get_prev_seg`, `get_first_seg`, `get_last_seg`,
`get_segm_class`, `get_segm_base`, `get_segm_para`, `get_segment_cmt`, `get_segm_num`, `get_defsr`,
`get_segment_cmt_ex`, `get_segm_by_sel_value`, `get_visible_segm_name`, `get_segm_name_buf`,
`get_group_selector`, `get_segment_alignment`, `get_segment_combination`, `is_spec_segm`, `is_visible_segm`,
`is_segm_locked`, `get_segm_by_name_ex`, `get_defsr_value`, `is_finally_visible_segm`, `get_first_fixup_seg`,
`get_next_fixup_seg`, `get_first_seg_ea`, `get_next_seg_ea`, `get_defsr_ea`, `get_segment_class`,
`get_segment_cmt_by_ea`, `get_segment_info`, `get_segment_info_by_num`, `get_segment_para`,
`get_segment_translations`, `get_selector_qty`, `is_same_segment`, `is_seg`, `is_segment_locked`

Stub:

`getnseg`, `add_segm`, `add_segm_ex`, `del_segm`, `set_segm_name`, `set_segm_class`, `set_segm_addressing`,
`set_segm_base`, `set_segm_start`, `set_segm_end`, `move_segm_start`, `move_segm_end`, `move_segm_strerror`,
`change_segment_status`, `set_segment_translations`, `segm_addressing`, `set_segment_cmt`, `set_defsr`,
`ask_seg`, `op_seg`, `set_segment_cmt_ex`, `set_segm_name_ex`, `set_segm_class_ex`, `set_group_selector`,
`sel2ea`, `ea2sel`, `find_free_selector`, `set_selector`, `del_selector`, `sel2para`, `find_selector`,
`setup_selector`, `add_segment_translation`, `del_segment_translations`, `set_segm_end_ea`,
`set_segm_start_ea`, `set_segm_base_addr`, `set_segment_alignment`, `set_segment_combination`,
`set_visible_segm`, `lock_segm`, `getseg_ex`, `getnseg_ex`, `set_segment_addressing`, `set_segment_base_ea`,
`set_segment_class`, `set_segment_cmt_by_ea`, `set_segment_info`, `set_visible_segment`, `add_segment_ex`,
`adjust_segment_diff`, `adjust_segment_ea`, `allocate_selector`, `change_segment_status_by_ea`,
`enumerate_segments_with_selector`, `enumerate_segments_with_selector_ea`, `enumerate_selectors`,
`getn_selector`, `lock_segment_by_ea`, `move_segm`, `move_segment`, `segm_adjust_diff`, `segm_adjust_ea`,
`segment_info_t__visible_name`, `std_out_segm_footer`, `std_out_segment_footer`, `update_segm`


### Bytes (11: Forwarded-generic 9, Stub 2)

Forwarded (generic):

`is_loaded_ea`, `get_byte_size`, `get_word_size`, `get_dword_size`, `get_qword_size`, `get_oword_size`,
`get_tbyte_size`, `get_bytes_and_mask`, `get_bytes_with_mask`

Stub:

`equal_bytes`, `visit_patched_bytes`


### Xrefs (54: Forwarded-generic 22, Stub 32)

Forwarded (generic):

`get_switch_info`, `get_switch_parent`, `get_switch_info_ex`, `get_cref_shift`, `get_dref_shift`, `is_switch`,
`get_jtable_size`, `get_first_cref_to_ex`, `get_next_cref_to_ex`, `get_first_cref_from_ex`,
`get_next_cref_from_ex`, `get_first_dref_to_ex`, `get_next_dref_to_ex`, `get_first_dref_from_ex`,
`get_next_dref_from_ex`, `get_first_fcref_from`, `get_next_fcref_from`, `get_first_fcref_to`,
`get_next_fcref_to`, `get_fcref_qty`, `get_cref_qty`, `get_dref_qty`

Stub:

`create_insn_and_xrefs`, `add_cref`, `del_cref`, `add_dref`, `del_dref`, `xrefblk_t_first_from`,
`xrefblk_t_next_from`, `xrefblk_t_first_to`, `xrefblk_t_next_to`, `create_switch_xrefs`, `calc_switch_cases`,
`del_switch_info`, `gl_xrefs`, `switch_info_t_get_jtable_element_size`, `xrefchar`, `add_dref_ex`,
`add_cref_ex`, `del_dref_ex`, `del_cref_ex`, `create_switch_table`, `calc_switch_cases_ex`,
`free_switch_info`, `find_switch_references`, `switchto_tform`, `has_jump_or_flow_xref`, `create_xrefs_from`,
`delete_all_xrefs_from`, `delete_switch_table`, `insn_add_cref`, `insn_add_dref`, `insn_add_off_drefs`,
`op_adds_xrefs`


### Heads/operands (79: Forwarded-generic 27, Stub 52)

Forwarded (generic):

`get_item_flag`, `get_item_refinfo`, `get_dtype_size`, `is_align_insn`, `is_call_insn`, `is_ret_insn`,
`is_indirect_jump_insn`, `is_database_flag`, `get_item_size_ea`, `get_item_end_ea`, `get_item_head_ea`,
`print_insn_mnem_buf`, `print_operand_buf`, `get_dtype_flag`, `get_dtype_by_size`, `is_floating_dtype`,
`get_opnum`, `is_database_ext`, `is_database_loaded`, `get_flags_by_size`, `get_flags_ex`,
`get_forced_operand`, `get_manual_insn`, `get_opinfo`, `get_possible_item_varsize`, `is_forced_operand`,
`is_manual_insn`

Stub:

`ua_mnem`, `ua_outop`, `out_insn`, `out_mnem`, `out_one_operand`, `out_imm`, `out_register`, `out_symbol`,
`out_value`, `construct_macro`, `decode_prev_insn`, `decode_preceding_insn`, `can_decode`,
`generate_disasm_line`, `delay_slot_insn`, `calc_gtn_flags`, `ua_outop2`, `ua_stkvar2`, `construct_macro2`,
`outctx_t_out_insn`, `outctx_t_out_mnem`, `outctx_t_out_operand`, `MakeLine`, `OutMnem`, `OutChar`, `OutLine`,
`out_snprintf`, `out_symbol_ex`, `out_long`, `create_insn_here`, `decode_insn_ex`, `insn_t_is_call`,
`insn_t_is_call_ind`, `insn_t_is_ret`, `insn_t_is_macro`, `insn_t_is_canon_insn`, `insn_t_has_prev_byte`,
`insn_t_get_canon_feature`, `insn_t_get_canon_mnem`, `has_insn_feature`, `insn_t_new`, `set_forced_operand`,
`set_manual_insn`, `calc_max_item_end`, `disable_flags`, `enable_flags`, `insn_create_op_data`,
`insn_create_stkvar`, `insn_get_next_byte`, `insn_get_next_dword`, `insn_get_next_qword`, `insn_get_next_word`


### Comments (15: Forwarded-generic 6, Stub 9)

Forwarded (generic):

`get_cmt_ea`, `get_any_cmt`, `get_member_cmt`, `get_func_cmt_rpt`, `get_bmask_cmt`, `get_predef_insn_cmt`

Stub:

`append_cmt`, `set_func_cmt`, `del_func_cmt`, `set_member_cmt`, `remove_func_tail_cmt`,
`append_func_tail_cmt`, `set_func_cmt_rpt`, `set_bmask_cmt`, `set_func_cmt_ea`


### UI/ask (97: Forwarded-generic 22, Stub 75)

Forwarded (generic):

`get_current_viewer`, `get_chooser_obj`, `get_current_widget`, `get_widget_type`, `get_widget_title`,
`get_viewer_place_type`, `get_viewer_user_data`, `get_curline`, `get_cursor`, `get_screen_ea_value`,
`get_output_curline`, `get_cursor_pos`, `get_curplace`, `get_current_tform`, `get_custom_viewer_place`,
`get_viewer_place`, `get_ea_viewer_history_info`, `is_chooser_widget`, `get_current_idasgn`,
`get_custom_data_format`, `get_custom_data_formats`, `is_attached_custom_data_format`

Stub:

`ask_long`, `ask_addr`, `ask_buttons`, `open_chooser`, `close_chooser`, `choose_choose`, `choose_refresh`,
`choose_close`, `close_widget`, `activate_widget`, `display_widget`, `find_widget`, `create_code_viewer`,
`create_empty_widget`, `set_widget_pos`, `refresh_idaview_anyway`, `refresh_choosers`, `beep`,
`execute_ui_requests`, `str2ea`, `ea2str`, `register_action`, `unregister_action`, `attach_action_to_menu`,
`attach_action_to_toolbar`, `attach_action_to_popup`, `detach_action_from_menu`, `detach_action_from_toolbar`,
`detach_action_from_popup`, `update_action_state`, `update_action_label`, `update_action_icon`,
`update_action_tooltip`, `update_action_shortcut`, `update_action_checked`, `process_ui_action`,
`show_wait_box`, `hide_wait_box`, `replace_wait_box`, `set_screen_ea`, `jumpto_ea`, `jumpto_addr`, `ui_jump`,
`ask_yn_q`, `ask_file`, `ask_buttons_q`, `ask_text`, `ask_str_def`, `ask_long_def`, `ask_addr_def`,
`ask_form`, `open_form`, `close_form`, `choose_srch`, `open_tform`, `close_tform`, `create_menu`,
`delete_menu`, `create_toolbar`, `delete_toolbar`, `create_tform`, `jumpto_custom_viewer`,
`set_custom_viewer_range`, `create_custom_viewer`, `close_viewer`, `process_pending_ui_messages`,
`delete_menu_item`, `process_ui_action_ex`, `ui_set_call_type`, `ui_get_udc_type`, `find_custom_data_format`,
`attach_custom_data_format`, `detach_custom_data_format`, `register_custom_data_format`,
`unregister_custom_data_format`


### Typeinf (317: Forwarded-generic 106, Stub 211)

Forwarded (generic):

`get_tinfo`, `get_op_tinfo`, `print_tinfo`, `get_named_type`, `get_named_type64`, `get_numbered_type`,
`get_ordinal_qty`, `get_ordinal_count`, `get_numbered_type_name`, `get_idati`, `get_tinfo_details`,
`get_tinfo_size`, `get_tinfo_pdata`, `get_tinfo_property`, `get_tinfo_property4`, `get_stock_tinfo`,
`get_tinfo_attr`, `get_tinfo_attrs`, `get_udm_by_tid`, `get_edm_by_tid`, `get_type_by_tid`, `get_tinfo_tid`,
`get_tinfo_by_edm_name`, `get_frame_var`, `get_named_type_tid`, `get_tid_name`, `get_tid_ordinal`,
`get_ordinal_limit`, `get_alias_target`, `get_tinfo_by_flags`, `get_realtype`, `get_vftable_ea`,
`is_ordinal_name`, `is_type_choosable`, `get_vftable_ordinal`, `get_scalar_bt`, `print_argloc`,
`get_stkarg_area_info`, `get_custom_callcnv`, `get_custom_callcnvs`, `get_compilers`, `get_arg_addrs`,
`get_idainfo_by_udm`, `print_cdata`, `get_enum_member_expr`, `get_udm_tid`, `get_struc`, `get_struc_id`,
`get_struc_name`, `get_struc_size`, `get_struc_idx`, `get_struc_qty`, `get_member_struc`, `is_struct`,
`is_enum0`, `is_enum1`, `get_type_ordinal`, `get_type_name`, `get_udm_by_fullname`, `get_type_flags`,
`is_type_const`, `is_type_volatile`, `is_type_void`, `is_type_unknown`, `is_type_ptr`, `is_type_complex`,
`is_type_struct`, `is_type_union`, `is_type_enum`, `is_type_arithmetic`, `is_type_floating`,
`is_type_integral`, `is_type_int`, `is_type_char`, `is_type_bool`, `is_type_array`, `is_type_func`,
`get_compiler_name`, `get_compiler_abbr`, `get_abi_name`, `get_compiler_id`, `is_type_sue`, `get_struc_frame`,
`get_enum`, `get_enum_name`, `get_enum_cmt`, `get_enum_size`, `get_enum_width`, `get_enum_flag`,
`get_enum_member`, `get_enum_member_by_name`, `get_enum_member_enum`, `get_enum_member_value`,
`get_enum_member_bmask`, `get_enum_member_name`, `get_enum_member_cmt`, `get_enum_qty`, `get_enum_idx`,
`get_enum_id`, `get_next_enum_member`, `get_prev_enum_member`, `get_first_serial_enum_member`,
`get_last_serial_enum_member`, `get_idati_ptr`, `get_struct_operand`, `is_enum`

Stub:

`set_tinfo`, `del_tinfo`, `apply_callee_tinfo`, `guess_tinfo`, `set_op_tinfo`, `parse_decl`, `parse_decls`,
`set_named_type`, `set_named_type64`, `del_named_type`, `alloc_type_ordinal`, `import_type`, `idc_parse_decl`,
`tinfo_t_get_named_type`, `tinfo_t_get_stock`, `tinfo_t_get_realtype`, `tinfo_t_serialize`,
`tinfo_t_deserialize`, `tinfo_t_create_simple_type`, `tinfo_t_is_func`, `tinfo_t_is_struct`,
`tinfo_t_is_union`, `tinfo_t_is_enum`, `tinfo_t_is_ptr`, `tinfo_t_is_array`, `tinfo_t_get_size`,
`tinfo_t_get_type_name`, `tinfo_t_copy`, `detach_tinfo_t`, `clear_tinfo_t`, `create_tinfo`, `verify_tinfo`,
`set_tinfo_property`, `set_tinfo_property4`, `serialize_tinfo`, `deserialize_tinfo`, `find_tinfo_udt_member`,
`visit_subtypes`, `compare_tinfo`, `lexcompare_tinfo`, `set_tinfo_attr`, `del_tinfo_attr`, `set_tinfo_attrs`,
`score_tinfo`, `save_tinfo`, `append_tinfo_covered`, `name_requires_qualifier`, `tinfo_get_innermost_udm`,
`tinfo_get_func_frame`, `tinfo_get_func_frame_ea`, `tinfo_t__build_anon_type_name`, `tinfo_t__create_tuple`,
`load_til_header`, `store_til`, `add_base_tils`, `first_named_type`, `next_named_type`, `copy_named_type`,
`apply_named_type`, `alloc_type_ordinals`, `del_numbered_type`, `enable_numbered_types`, `set_type_alias`,
`resolve_typedef`, `remove_tinfo_pointer`, `value_repr_t__from_opinfo`, `value_repr_t__print_`,
`value_repr_t__parse_value_repr`, `udt_type_data_t__find_member`, `udt_type_data_t__get_best_fit_member`,
`udt_type_data_t__deduplicate_members`, `udt_type_data_t__build_autoname`, `udm_t__compare_with`,
`enum_type_data_t__get_max_serial`, `enum_type_data_t__set_value_repr`, `enum_type_data_t__get_value_repr`,
`sort_til`, `compact_til`, `add_til`, `del_til`, `decorate_name`, `gen_decorate_name`,
`create_numbered_type_name`, `compact_numbered_types`, `set_type_choosable`, `set_vftable_ea`,
`append_argloc`, `extract_argloc`, `copy_argloc`, `cleanup_argloc`, `compare_arglocs`,
`install_custom_argloc`, `remove_custom_argloc`, `retrieve_custom_argloc`, `verify_argloc`, `optimize_argloc`,
`for_all_arglocs`, `register_custom_callcnv`, `unregister_custom_callcnv`, `find_custom_callcnv`,
`append_abi_opts`, `remove_abi_opts`, `has_abi_opt`, `set_compiler_string`, `switch_to_rust`, `h2ti`,
`guess_func_cc`, `dump_func_type_data`, `calc_retloc`, `calc_arglocs`, `calc_varglocs`,
`func_has_stkframe_hole`, `lower_type`, `replace_ordinal_typerefs`, `resolve_field_path`, `visit_stroff_udms`,
`unpack_idcobj_from_idb`, `unpack_idcobj_from_bv`, `pack_idcobj_to_idb`, `pack_idcobj_to_bv`, `format_cdata`,
`calc_number_of_children`, `visit_edms`, `choose_local_tinfo`, `choose_local_tinfo_and_delta`,
`build_anon_type_name`, `udm_t_serialize`, `udm_t_deserialize`, `calc_stkvar_struc_offset`,
`enum_import_names`, `del_struc`, `del_struc_member`, `add_struc_member`, `op_enum`, `append_struct_fields`,
`clear_func_struct`, `choose_named_type`, `choose_enum`, `choose_struc`, `tinfo_t_get_realtype_ex`,
`tinfo_t_get_size_ex`, `tinfo_t_get_ordinal`, `tinfo_t_is_typedef`, `tinfo_t_is_forward_decl`,
`tinfo_t_is_const`, `tinfo_t_is_volatile`, `tinfo_t_is_complex`, `tinfo_t_is_varstruct`, `tinfo_t_is_udt`,
`tinfo_t_is_floating`, `tinfo_t_is_integral`, `tinfo_t_is_arithmetic`, `tinfo_t_is_scalar`, `tinfo_t_is_void`,
`tinfo_t_is_bool`, `tinfo_t_is_char`, `tinfo_t_is_int`, `tinfo_t_is_uint`, `tinfo_t_is_unknown`,
`tinfo_t_is_bitfield`, `tinfo_t_get_type_by_tid`, `tinfo_t_get_tid`, `tinfo_t_get_final_element`,
`tinfo_t_get_array_element`, `tinfo_t_get_ptrarr_object`, `tinfo_t_get_pointed_object`, `tinfo_t_get_nargs`,
`tinfo_t_get_rettype`, `tinfo_t_get_arg`, `tinfo_t_remove_ptr_or_array`, `tinfo_t_clr_const_volatile`,
`tinfo_t_get_udt_nmembers`, `tinfo_t_find_udm`, `tinfo_t_get_udm`, `tinfo_t_is_pvoid`, `tinfo_t_is_paf`,
`tinfo_t_get_sign`, `read_tinfo_bitfield_value`, `write_tinfo_bitfield_value`, `calc_tinfo_gaps`,
`remove_pointer`, `copy_tinfo_t`, `apply_tinfo`, `apply_once_tinfo_and_name`, `apply_tinfo_to_stkarg`,
`deref_ptr`, `set_abi_name`, `default_compiler`, `set_compiler`, `gen_use_arg_tinfos`, `begin_type_updating`,
`end_type_updating`, `begin_type_updating_utterly`, `validate_idb_names`, `getn_enum`, `add_enum`, `del_enum`,
`set_enum_name`, `set_enum_cmt`, `set_enum_flag`, `set_enum_bf`, `set_enum_width`, `add_enum_member`,
`del_enum_member`, `set_enum_member_name`, `set_enum_member_cmt`, `for_all_enum_members`,
`choose_enum_by_value`, `tinfo_t_new`, `udm_t_new`, `udt_type_data_t_new`


### Graph (6: Forwarded-generic 0, Stub 6)

Stub:

`create_graph_viewer`, `viewer_get_gli`, `gen_flow_graph`, `gen_simple_call_chart`, `gen_complex_call_chart`,
`new_graph_viewer`


### Netnode (28: Implemented in-memory 23, Stub 5)

Implemented (local `shim_netnode_*` table):

`netnode_exist`, `netnode_create`, `netnode_kill`, `netnode_altval`,
`netnode_altset`, `netnode_altdel`, `netnode_supval`, `netnode_supset`, `netnode_supdel`,
`netnode_supstr`, `netnode_hashval`, `netnode_hashset`, `netnode_hashdel`, `netnode_hashstr`,
`netnode_blobsize`, `netnode_getblob`, `netnode_setblob`, `netnode_delblob`, `netnode_set`,
`netnode_delvalue`, `netnode_rename`, `netnode_get_name`, `netnode_valstr`

Stub:

`netnode_start`, `netnode_end`, `netnode_index`, `netnode_valobj`, `netnode_new`


### Debugger (41: Forwarded-generic 9, Stub 32)

Forwarded (generic):

`get_process_state`, `get_reg_val`, `get_bpt_qty`, `get_bpt`, `get_bpt_ea`, `get_dbg_byte`, `is_debugger_on`,
`is_debugger_memory`, `is_debugger_busy`

Stub:

`dbg`, `request_step_into`, `request_step_over`, `request_run_to`, `request_continue_process`,
`request_suspend_process`, `request_exit_process`, `request_detach_process`, `run_to`, `wait_for_next_event`,
`set_reg_val`, `add_bpt`, `del_bpt`, `enable_bpt`, `check_bpt`, `getn_bpt`, `update_bpt`, `continue_process`,
`suspend_process`, `step_into`, `step_over`, `step_until_ret`, `attach_process`, `detach_process`,
`start_process`, `exit_process`, `read_dbg_memory`, `write_dbg_memory`, `invalidate_dbgmem_contents`,
`invalidate_dbgmem_config`, `under_debugger`, `dbg_appcall`


### Hex-Rays (70: Forwarded-generic 7, Stub 63)

Forwarded (generic):

`get_widget_vdui`, `get_hexrays_version`, `get_widget_vdui_compat`, `get_frame_lvar_size`,
`get_hexrays_version_string`, `is_hexrays_func`, `get_ctree_root`

Stub:

`decompile_many`, `clear_cached_cfuncs`, `open_pseudocode`, `close_pseudocode`, `vdui_t_get_cfunc`,
`vdui_t_refresh_view`, `vdui_t_refresh_ctext`, `vdui_t_switch_to`, `vdui_t_get_current_item`,
`install_microcode_filter`, `cfunc_t_get_ea`, `cfunc_t_get_pseudocode`, `cfunc_t_refresh_func_ctext`,
`cfunc_t_save_user_labels`, `cfunc_t_save_user_cmts`, `cfunc_t_save_user_numforms`,
`cfunc_t_save_user_iflags`, `cfunc_t_save_user_unions`, `cfuncptr_t_get`, `mba_t_get_mblock`,
`mblock_t_get_pred`, `mblock_t_get_succ`, `hexrays_failure_t_desc`, `hexdsp_t_decompile`,
`open_pseudocode_view`, `close_pseudocode_view`, `mark_cfunc_dirty`, `clear_cached_cfunc`,
`decompile_snippet`, `ctree_item_t_get_ea`, `cexpr_t_is_call`, `citem_t_is_expr`, `citem_t_get_opname`,
`cfunc_t_get_lvars`, `cfunc_t_get_warnings`, `cfunc_t_get_pseudocode_text`, `cfunc_t_user_cmts_begin`,
`cfunc_t_user_cmts_end`, `cfunc_t_remove_unused_labels`, `cfunc_t_get_user_cmt`, `cfunc_t_set_user_cmt`,
`lvar_t_name`, `lvar_t_type`, `lvar_t_location`, `lvar_t_width`, `lvar_t_is_stk_var`, `lvar_t_is_reg_var`,
`lvar_t_is_arg_var`, `vdui_t_ctree_to_disasm`, `vdui_t_get_func_ea`, `microcode_t_get_mba`, `minsn_t_is_call`,
`minsn_t_is_ret`, `minsn_t_is_jmp`, `mba_t_verify`, `mba_t_build_graph`, `mba_t_dump`,
`mba_t_mark_chains_dirty`, `mba_t_term`, `mba_t_optimize_local`, `mba_t_optimize_global`,
`lvar_off_to_frame_off`, `cfuncptr_t_new`


### Other (447: Forwarded 154, Implemented 8, Seeded 1, Stub 284)

Forwarded (generic):

`is_miniidb`, `get_color_tag`, `get_addr_tag`, `get_sourcefile`, `get_source_linnum`, `get_selection`,
`get_basic_file_type`, `get_fileregion_ea`, `get_fileregion_offset`, `get_path`,
`get_input_file_path`, `get_plugin_options`, `is_trusted_idb`, `get_ph`, `get_ash`, `next_not_tail`, `prev_not_tail`, `get_idainfo_by_type`,
`get_reg_info`, `is_basic_block_end`, `get_default_dataseg`, `get_asm_inc_file`, `get_hexdump_ea`,
`get_auto_state`, `is_auto_enabled`, `get_input_file_md5`, `get_process_info`, `get_entry_qty`,
`get_entry_ordinal`, `get_entry`, `get_entry_forwarder`, `get_fixup`, `get_first_fixup_ea`,
`get_next_fixup_ea`, `get_prev_fixup_ea`, `get_fixups`, `get_fixup_value`, `get_frame`, `get_frame_part`,
`get_frame_retsize`, `get_frame_args_size`, `get_frame_size`, `get_spd`, `get_effective_spd`, `get_sp_delta`,
`get_stkpnt`, `get_min_spd_ea`, `get_import_module_qty`, `get_ida_subdirs`, `get_input_file_size`,
`get_idb_path`, `is_miniidb_ida`, `get_database_flag`, `get_elapsed_secs`, `get_kernel_version`,
`is_msg_inited`, `get_library_version`, `get_ida_notepad_text`, `get_max_strlit_length`,
`get_strlit_contents`, `get_member`, `get_member_size`, `get_sptr`, `get_best_fit_member`, `is_varsize_item`,
`is_defarg0`, `is_defarg1`, `is_off0`, `is_off1`, `is_char0`, `is_char1`, `is_numop0`, `is_numop1`, `is_seg0`,
`is_seg1`, `is_stroff0`, `is_stroff1`, `is_stkvar0`, `is_stkvar1`, `get_abits`, `get_float_size`,
`get_double_size`, `get_pack_real_size`, `get_default_radix`, `get_radix`, `is_invsign`, `is_bnot`,
`is_lzero`, `is_in_ilist`, `is_spec_ea`, `get_output_ptr`, `get_lookback`, `get_elt_size`, `get_dock_pos`,
`is_refresh_requested`, `get_view_renderer_type`, `get_kernel_version_64`, `get_plugin_info`,
`get_fileregions_qty`, `get_fileregion_info`, `is_ida_library`, `get_archive_path`, `print_decls`,
`get_frame_member_by_id`, `is_special_frame_member`, `get_next_entry`, `get_qerrno`,
`get_strlit_contents_utf8`, `get_utf8_contents`, `is_bf`, `get_qerrno_ptr`, `get_cp_validity`,
`get_custom_data_type`, `get_custom_data_types`, `get_data_value`, `get_first_hidden_range`,
`get_first_hidden_range_ea`, `get_hidden_range`, `get_hidden_range_info`, `get_hidden_range_info_by_num`,
`get_hidden_range_num`, `get_hidden_range_qty`, `get_idasgn_desc`, `get_idasgn_qty`, `get_idasgn_title`,
`get_immvals`, `get_last_hidden_range`, `get_last_hidden_range_ea`, `get_mapping`, `get_mappings_qty`,
`get_next_hidden_range`, `get_next_hidden_range_ea`, `get_prev_hidden_range`, `get_prev_hidden_range_ea`,
`get_spoiled_reg`, `get_stroff_path`, `get_tail_owner`, `get_tail_referer`, `get_tail_referer_qty`,
`get_tail_referers`, `get_zero_ranges`, `is_char`, `is_custfmt`, `is_defarg`, `is_fltnum`, `is_manual`,
`is_numop`, `is_off`, `is_stkvar`, `is_stroff`, `is_suspop`, `is_valid_cp`, `print_fpval`, `print_strlit_type`

Implemented (local, 2027-01-01):

`tag_remove`, `tag_strlen`, `tag_skipcodes`, `tag_advance`, `qstrlen`, `qstrcmp`, `qstricmp`, `is_idaq`

Seeded (local, 2027-01-01):

`is_mapped`

Stub:

`set_tail_owner`, `plan_to_apply_idasgn`, `apply_idasgn_to`, `take_memory_snapshot`, `rebase_program`,
`has_external_refs`, `find_unknown`, `find_defined`, `find_code`, `find_data`, `find_imm`, `find_text`,
`find_binary`, `search_binary`, `find_reg_access`, `find_suspop`, `find_error`, `find_notype`, `bin_search`,
`gl_comm`, `add_sourcefile`, `del_sourcefile`,
`set_source_linnum`, `install_user_defined_prefix`, `umsg`, `open_url`, `callui`, `take_database_snapshot`,
`restore_database_snapshot`, `display_copyright_warning`, `clear_refresh_request`, `read_selection`,
`request_refresh`, `wasBreak`, `user_cancelled`, `set_ida_state`, `may_create_stkvars`, `may_trace_sp`,
`gen_file`, `load_binary_file`, `file2base`, `base2file`, `mem2base`, `reload_file`, `set_path`,
`build_snapshot_tree`, `flush_buffers`, `save_database`, `extract_module_from_archive`,
`set_processor_type`, `set_target_assembler`, `set_default_dataseg`, `gen_asm_or_lst`,
`assemble`, `apply_cdecl`, `auto_wait`, `auto_is_ok`, `plan_ea`, `plan_range`, `auto_mark_range`,
`auto_unmark`, `auto_mark`, `auto_make_code`, `auto_make_proc`, `reanalyze_callers`, `revert_ida_decisions`,
`auto_apply_type`, `auto_apply_tail`, `auto_postpone_analysis`, `enable_auto`, `show_auto`,
`set_ida_state_auto`, `install_udc_filter`, `mbl_array_t_get_block`, `set_inf_attr`,
`retrieve_input_file_md5`, `retrieve_input_file_sha256`, `set_processor_type_idp`, `run_requests`,
`add_entry`, `set_entry_forwarder`, `exists_fixup`, `set_fixup`, `del_fixup`, `add_frame`, `del_frame`,
`set_frame_size`, `update_fpd`, `define_stkvar`, `free_regvar`, `add_regvar`, `add_auto_stkpnt`, `del_stkpnt`,
`reg_read_string`, `reg_write_string`, `reg_read_int`, `reg_write_int`, `reg_read_binary`, `reg_write_binary`,
`reg_delete_subkey`, `reg_delete_tree`, `reg_update_strlist`, `reg_delete`, `reg_subkey_exists`, `reg_exists`,
`getsysfile`, `idadir`, `cleanup_appcall`, `init_database`, `open_database`, `close_database`,
`set_database_flag`, `enable_console_messages`, `call_nav_colorizer`, `set_database_flag_bits`,
`clr_database_flag_bits`, `set_ida_notepad_text`, `can_place32`, `calc_max_align`, `calc_min_align`,
`calc_def_align`, `set_member_type`, `has_value`, `op_plain_offset`, `op_offset`, `op_offset_ex`, `op_num`,
`op_char`, `op_dec`, `op_hex`, `op_oct`, `op_bin`, `op_flt`, `op_stroff`, `op_stkvar`, `op_reg`,
`clr_op_type`, `toggle_sign`, `toggle_bnot`, `toggle_invsign`, `leading_zero_important`, `set_abits`,
`set_default_radix`, `noType`, `allocate_defargs`, `segtype`, `create_outctx`, `outctx_t_flush_outbuf`,
`outctx_t_term_outctx`, `outctx_t_make_line`, `outctx_t_gen_printf`, `init_output_buffer`,
`term_output_buffer`, `calc_jump_table_target`, `load_custom_icon`, `free_custom_icon`, `set_dock_pos`,
`view_range_refresh`, `refresh_view`, `linearray_t_beginning`, `linearray_t_ending`, `linearray_t_set_place`,
`simpleline_place_t_get_ea`, `clr_cancelled`, `show_addr`, `execute_sync`, `execute`, `gen_idb_event`,
`gen_exe_file`, `gen_file_ex`, `load_and_run_plugin`, `run_plugin`, `load_plugin`, `unload_plugin`,
`invoke_plugin`, `plugin_t_run`, `plugin_t_init`, `plugin_t_term`, `flush_buffers_ex`, `load_ids_module`,
`build_loaders_list`, `load_loader_module`, `negated_relation`, `swap_relation`, `inverse_relation`,
`qstring_c_str`, `qstring_length`, `qstring_clear`, `qstring_resize`, `qstring_append`, `contains_fixups`,
`fixup_data_t_get_value`, `add_frame_member`, `del_frame_member`, `set_frame_member_type`, `frame_off_args`,
`frame_off_retaddr`, `frame_off_savregs`, `frame_off_lvars`, `qfree`, `qalloc`, `qrealloc`, `qstrdup`,
`qmemcpy`, `qmemset`, `qmemmove`, `qstpncpy`, `qvsnprintf`, `qerrcode`,
`qexit`, `set_qerrno`, `qstrerror`, `tag_remove_cstr`, `tag_addr`, `calc_prefix_color`, `calc_bg_color`,
`set_tag_color`, `skip_utf8`, `str2user`, `user2str`, `parse_json`, `serialize_json`, `qvector_reserve`,
`qvector_resize`, `qnew`, `qalloc_or_throw`, `simpleline_place_t_new`, `qstring_new`, `qstring_from_cstr`,
`opinfo_t_new`, `op_t_new`, `set_cp_validity`, `set_immd`, `set_lzero`, `set_op_type`, `set_opinfo`,
`set_tail_owner_ea`, `can_define_item`, `has_external_refs_ea`, `add_byte`, `add_dword`, `add_hidden_range`,
`add_mapping`, `add_qword`, `add_word`, `calc_dataseg`, `calc_idasgn_state`, `create_16bit_data`,
`create_32bit_data`, `del_hidden_range`, `del_idasgn`, `del_mapping`, `del_value`, `find_byte`, `find_byter`,
`find_custom_data_type`, `find_free_chunk`, `next_chunk`, `next_that`, `next_visea`, `prev_chunk`,
`prev_that`, `prev_visea`, `apply_startup_sig`, `change_storage_type`, `chunk_size`, `chunk_start`,
`clr_lzero`, `correct_address`, `determine_rtl`, `format_charlit`, `getn_hidden_range`, `map_code_ea`,
`nbits`, `num_flag`, `op_based_stroff`, `op_custfmt`, `parse_binpat_str`, `register_custom_data_type`,
`revert_byte`, `unregister_custom_data_type`, `update_hidden_range`, `update_hidden_range_info`, `use_mapping`


