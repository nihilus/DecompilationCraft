# IDA Python API bindings (`--python`)

Run an ordinary IDAPython script against this tool's database:

```sh
decompilation-craft --python SCRIPT.py [--file DB]
                    [--save-project OUT.dcproj] [--python-dir DIR]
                    [-- ARGS...]
python3 -m py_compile python/*.py python/ida/*.py python/ghidra/*.py   # shim sanity check (no broker needed)
```

With no `--file`, the demo database is loaded (as with `--idc`).
Arguments after `--` become the script's `sys.argv[1:]`.
`--save-project` writes the (possibly renamed/commented) database
as a `.dcproj` afterwards — including after a script failure,
matching `--idc`. Writes made by the script (renames, comments,
struct edits, byte patches) apply to the in-memory database
immediately and persist only through that save.

Exit codes mirror `--idc`: `2` for a missing script argument,
`3` for load/spawn failures and any script failure (traceback on
stderr). A clean script exit (or `SystemExit(0)`) is `0`.

## How it works

There is **no embedded interpreter**: pyo3 is not vendored in
this tree and no network-fetched dependencies are used. The
binary (Rust, `src/scripting/python_host.rs`) loads the database,
then spawns

```
python3 -u -m dc_runner SCRIPT [ARGS...]
```

with `PYTHONPATH` set to the `python/` shim directory (found via
`--python-dir`, `$DC_PYTHON_DIR`, `<exe>/python`, `<exe>/../python`,
`<exe>/../../python`, `./python`, or the source tree — the first
candidate containing `dc_runner.py` wins); the runner
also puts `python/ida/` on `sys.path` so `import idaapi` and the
other `ida_*` shims resolve as top-level modules. And
`DC_PYTHON3` overriding the interpreter (default `python3`,
>= 3.8 for module `__getattr__`; developed against 3.12). The
runner replaces `sys.stdout` with a forwarding writer and the
two sides speak one JSON object per line over the child's
stdin/stdout (stderr is inherited, so tracebacks pass through).
`print()` / `sys.stdout.write()` therefore appear on the tool's
stdout in order, and `idaapi.msg()` writes there too.

Broker request: `{"id":N,"verb":"...","args":[...]}`; response:
`{"id":N,"ok":true,"result":...}` or
`{"id":N,"ok":false,"kind":"NotImplemented"|"Error","error":"..."}`.
Bytes travel as `{"__b":"<hex>"}`. The generic `idc` verb
delegates to the same `DatabaseIdcHost` operations as `--idc`;
richer verbs (`list_functions`, `decompile`, `xrefs_to`, ...)
query the `Database` directly. Script output written straight
to fd 1 (e.g. `os.write(1, ...)`) corrupts the broker channel
and aborts the run with exit 3 — use `print`/`sys.stdout`.

**Unsupported calls fail loudly**: they raise
`NotImplementedError` naming the IDA entry point (missing
attributes hit a module-level `__getattr__`), never a silently
wrong stub. Host-side IDC unknowns surface the same way. Every
shim module's `__getattr__` raises `AttributeError` for dunder
names (`__path__`, ...) so `hasattr`/import machinery probes work
instead of raising `NotImplementedError`.

## Limits

- One database per process; no debugger, no interactive screen
  (`jumpto`/dialogs raise; legacy `idc.Ask*` return their headless
  defaults, as in `--idc`).
- Sentinels differ at the broker boundary only: Python wrappers
  convert the IDC host's `-1` to `BADADDR` where IDAPython does.
- `get_bytes` past a segment end returns what is available
  (IDA returns `None`); `get_strlit_contents` returns `None`
  when no string is found.
- Xref `type` codes are approximate (call/jump/cond-jump/flow,
  data-read); `iscode` is authoritative. Only branch/call targets
  and RIP-relative data targets are modelled. `add_cref` records
  extra refs (`db.extra_xrefs`, saved as project `xref` lines)
  merged into every xref walk; `del_cref` removes only those —
  derived refs are not deletable.
- Operand types are heuristic except `o_near`, which is gated on
  the host-reported instruction kind (`Call`/`Jump`/`CondJump`
  with a target); other cases: RIP-relative `[...]` -> `o_displ`,
  known register names -> `o_reg`, plain or trailing integers
  (`i32.const 42`) -> `o_imm`, resolvable names -> `o_near`.
- Struct/enum/file state persists across broker calls within one
  run: `PythonHost` retains the IDC host's registries (enums,
  enum members/widths/flags/comments, struct ids, member
  sizes/comments, open files, `Batch` flag) in an
  `IdcRetainedState` handed to each per-call host (struct
  definitions themselves live in `db.local_types`). Enum
  definitions and member comments are kept host-side only (not
  persisted by `--save-project`). `patch_bytes` must fit
  inside one segment. Imports are a flat list (`db.imports`); the
  `ida_nalt` module queries synthesise one unnamed module (index
  0) when it is non-empty. Segment selectors are not stored
  (`segment_t.sel` is 0): `get_segm_by_sel` matches by segment
  index. `add_segm` adds a zero-filled, non-overlapping segment
  (16 MiB host cap).
- `find_binary` searches forward only (`flags` ignored);
  `find_text` is a case-sensitive substring search over
  disassembly text from the start address.
- The GUI has no Python runner; `--python` is headless-only.
- `ida_loader` answers only `get_input_file_path`/`get_root_filename`
  and `get_path(PATH_TYPE_CMD)` from the broker `info` verb's
  `input_path` (`db.path`); `PATH_TYPE_IDB`/`PATH_TYPE_ID0` and the
  plugin/file-loading surface raise (no IDB or loader model).
- Stack frames (`ida_frame`), auto-analysis (`ida_auto`), segment
  registers (`ida_segregs`), offsets (`ida_offset`), netnodes
  (`ida_netnode`), graphs/GDL (`ida_gdl`, `ida_graph`) and the
  debugger (`ida_dbg`) are not modelled; their modules import and
  expose explicit structures that raise `NotImplementedError` naming
  the entry point.
- `ida_typeinf.apply_tinfo`/`set_tinfo`/`guess_tinfo` still raise:
  there is no per-address type store in the database. Function
  comments (`get_func_cmt`/`set_func_cmt`) are not modelled either.

## Coverage

Status: **host** = implemented against the database,
**IDC** = delegated to the `--idc` host operations,
**raises** = explicit `NotImplementedError`.

### `idaapi`

| Area | Entry points | Status |
|---|---|---|
| Info | `get_inf_attr` (MIN/MAX/ENTRY), `get_min_ea`, `get_max_ea`, `inf_get_*`, `MinEA`, `MaxEA`, `get_input_file_path`, `get_root_filename` | host |
| Names | `get_name`/`get_ea_name` (cached; `""` when unnamed), `set_name`, `loc_by_name`, `get_name_ea`/`get_name_ea_simple` (database-wide lookup) | host + IDC |
| Functions | `get_func` (`func_t`), `get_func_name`, `get_first_func`, `get_next_func`, `get_prev_func`, `find_func_end`, `get_func_flags` (always 0) | host + IDC |
| Functions | `add_func`/`create_func` (`func_t` or `None`), `del_func` (bool) | host + IDC |
| Disassembly | `print_insn_mnem`, `print_operand`, `generate_disasm_line`/`GetDisasm`, `get_disasm`, `get_op_type`, `get_operand_value`, `get_flags`, `decode_insn` (`insn_t`/`op_t`) | host + IDC |
| Heads | `get_item_size`, `next_head`/`prev_head`, `next_item`/`prev_item` (bound args honoured in Python) | host + IDC |
| Xrefs | `get_first/next_cref_from/to`, `get_first/next_dref_from` (IDC), `get_first/next_dref_to` (broker `xrefs_to` filtered in Python), `xrefblk_t` | host + IDC |
| Xrefs | `add_cref`/`del_cref` (script-added refs, merged into all xref walks) | host |
| Bytes | `get_byte/word/dword/qword`, `get_bytes`, `patch_bytes`, `get_strlit_contents`, `is_code`/`is_data`/`is_unknown`/`is_func` | host + IDC |
| Segments | `get_segment` (`segment_t`), `get_segm_by_name`, `get_segm_name`, `get_first_seg`, `get_next_seg`, `get_segm_start/end`, `get_segm_qty` | host + IDC |
| Segments | `get_segm_by_sel` (by segment index; selectors not stored), `set_segm_name`, `add_segm` (zero-filled, non-overlapping) | host |
| Comments | `get_cmt`, `set_cmt`, `del_cmt` (`repeatable` ignored) | host + IDC |
| Search | `find_binary` (text or raw bytes), `find_text` | IDC |
| Structures | `get_struc_id`, `add_struc`, `get_struc_size`, `del_struc`, `set_struc_name` | IDC |
| Output/misc | `msg`, `warning`, `info`, `qexit`, `batch`, `get_screen_ea` | host |
| Output/misc | `jumpto`, `ask_yn` | raises |
| Constants | `BADADDR`, `INF_*`, `SEGPERM_*`, `o_*`, `SN_*`, `fl_*`/`dr_*`, `SEARCH_*` | defined (SN flags ignored) |
| Anything else | any other attribute | raises via `__getattr__` |

### `idautils` — host-backed

`Functions(start, end)`, `Heads(start, end)`, `FuncItems(ea)`,
`Names()`, `Strings()` (`StringItem`), `XrefsTo`/`XrefsFrom`
(`XrefInfo`, flags `XREF_ALL/XREF_CODE/XREF_DATA`), `CodeRefsTo`/
`CodeRefsFrom` (accept `flow`; `flow=0` drops ordinary `fl_F`
refs), `DataRefsTo`, `DataRefsFrom`, `Segs()`, `Segments()`,
`Entries()` (0-based index, ea, name), `Structs()` (ordinal, sid,
name), `StructMembers(sid)` (offset, name, size),
`DecodeInstruction(ea)`, `DecodePreviousInstruction(ea)`,
`XrefTypeName(code)`, `GetDataList(ea, count, itemsize)`,
`PutDataList(ea, list, itemsize)`, `GetIdbDir()`. Anything else
raises.

### `idc` (legacy) — host-backed / IDC

`GetFunctionName`, `GetFunctionStart`, `LocByName`, `GetName`,
`MakeName`/`MakeNameEx`, `MinEA`/`MaxEA`, `EntryPoint`,
`NextHead`/`PrevHead`, `NextItem`/`PrevItem`, `GetItemSize`/
`ItemSize`, `GetDisasm`, `GetMnem`/`PrintInsnMnem`, `GetOpnd`/
`PrintOperand`, `GetOperandValue`, `GetOpType`, `GetByte`/`Byte`,
`GetWord`/`Word`, `GetDword`/`Dword`, `GetQword`/`Qword`,
`GetString`, `SegName`, `SegStart`, `SegEnd`, `FirstSeg`,
`NextSeg`, `GetComment`/`SetComment`/`MakeComm`,
`FindBinary`, `FindText`, `FindFuncEnd`, `NextFunction`,
`PrevFunction`, `ScreenEA`, `Demangle` (IDC broker, real demangler;
identity when nothing matches),
`GetLongPrm`/`GetShortPrm`, `Batch`, `AskYN`/`AskYesNo`/`AskAddr`/
`AskLong`/`AskStr`/`AskFile` (headless defaults), `msg`/`Message`,
`Warning`, `printf`, `sprintf`, `exit`/`Quit`, `INF_*`.
Also `AddEnum`/`GetEnum`/`GetEnumName`/`AddConstEx`/`SetEnumBf`/
`GetConstByName`/`GetConstName`/`GetConstValue` (host-retained
enum registry), `AddBpt`/`DelBpt`/`GetBptQty`/`GetBptEA`,
`ToggleBookmark`/`GetBookmarkQty`/`GetBookmarkEA`, `GetFlags`/
`get_flags`, `FirstFunction`, structure
`GetStrucId`/`AddStruc`/`GetStrucName`/`GetStrucSize`/`DelStruc`/
`SetStrucName`/`AddStrucMember`/`DelStrucMember`/`GetMemberName`/
`GetMemberSize`/`SetMemberName`/`GetMemberComment`/
`SetMemberComment`, item editing
`MakeByte`/`MakeWord`/`MakeDword`/`MakeQword`/`MakeArray`/
`MakeStr`/`MakeData`/`DelItems`/`PatchByte`/`PatchWord`/
`PatchDword`/`PatchQword`, and
`get_input_file_path`/`get_root_filename`. Exact-name `idaapi`
fallbacks are re-exported; the rest raises.

### Split modules — thin re-exports over `idaapi`

Every split module below lives in `python/ida/<module>.py` and is
imported top-level (`import ida_bytes`) via the runner's `sys.path`
entry; the broker itself is `python/dc_broker.py` and the entry
point is `python/dc_runner.py`.

| Module | Implemented | Raises |
|---|---|---|
| `ida_bytes` | `get_byte/word/dword/qword` (+ `get_wide_*` aliases), `get_bytes`, `patch_bytes/byte/word/dword/qword` (little-endian), `get_strlit_contents`, `get_item_size`, `get_flags`, `is_code/data/unknown`, `find_binary` (legacy + modern forms), `bin_search` (mask bytes `FF/00/0F/F0`), `make_byte`/`make_str` (validation only) | other attributes |
| `ida_funcs` | `get_func`, `get_func_name`, `get_first_func`, `get_next/prev_func`, `find_func_end`, `get_func_flags`, `get_func_start/end`, `add_func`/`create_func`, `del_func`, `func_t` | others |
| `ida_hexrays` | `decompile(ea, flags=0)` -> `cfunc_t` (a `str`), `decompile_func`, `init_hexrays_plugin()` -> `True` (extension kwarg `backend="hexrays"`) | `mark_cfunc_dirty`, others; missing function -> `DecompilationFailure` |
| `ida_kernwin` | `msg`, `warning`, `info`, `get_screen_ea`; wait-box no-ops returning `True`/`None` | `jumpto`, `ask_yn`, `ask_str`, `user_input`, others |
| `ida_name` | `get_name`, `get_ea_name`, `set_name`, `loc_by_name`, `get_name_base`, `get_name_ea`, `get_name_ea_simple` | others |
| `ida_enum` | `add_enum`/`del_enum`, `get_enum`/`get_enum_qty`/`get_enum_idx`, `get/set_enum_name`, `get/set_enum_cmt`, `get/set_enum_width`, `get/set_enum_flag`, `get_enum_size`, `is_bf`/`set_enum_bf`, `add_enum_member`/`del_enum_member`, `get_enum_member`/`get_enum_member_by_name`/`get_enum_member_enum`/`get_enum_member_name`/`get_enum_member_value`/`get_enum_member_bmask`, `get/set_enum_member_name/cmt`, `get_first/last/next/prev_enum_member`, `get_first/last/next/prev_bmask`, `get/set_bmask_name/cmt`, constants `BADENUM`, `DEFMASK`, `MAX_ENUM_SERIAL`, `ENUM_MEMBER_ERROR_*` (host-retained for the run; not persisted) | others |
| `ida_segment` | segment getters above, `get_segm_by_sel`, `set_segm_name`, `add_segm`, `segment_t`, `SEGPERM_*` | others |
| `ida_nalt` | `get_input_file_path`, `get_root_filename`, `retrieve_input_file_path`, `get_import_module_qty`/`get_import_module_name` (one synthesised unnamed module), `enum_import_names` (callback stop-on-`False`), `get_imported_name(ea)` | others |
| `ida_ida` | `INF_*`, `get_inf_attr`, `inf_get_min_ea/max_ea/entry_point/start_ea` | others |
| `ida_xref` | all `get_first/next_cref/dref_*`, `add_cref`/`del_cref`, `fl_*`/`dr_*` constants | `decode_predefined_insn`, others |
| `ida_ua` | `decode_insn`, `insn_t`, `op_t`, `print_insn_mnem`, `print_operand`, `get_op_type`, `get_operand_value`, `get_item_size`, `o_*` | others |
| `ida_lines` | `generate_disasm_line`, `get_disasm`, `tag_remove` | others |
| `ida_struct` | `get_struc_id`, `add_struc`, `del_struc`, `set_struc_name`, `get_struc_size/name`, `add/del_struc_member`, `get_member_name/size`, `get_first/next_member`, `set_member_name`, `get/set_member_comment` (stored host-side within the run; not persisted by `--save-project`), `FF_*` constants | others |
| `ida_entry` | `get_entry_qty`, `get_entry_ordinal` (1-based), `get_entry_name`, `get_entry` | others |
| `ida_search` | `find_text`, `find_binary(start, pattern)` | others |
| `ida_typeinf` | `tinfo_t` (name/shape subset: primitives + LocalType names via `structs`, `get_size`, `is_func/is_ptr/is_array/is_struct/is_union/is_enum`, `get_named_type`, `clear`/`copy`), `parse_decl` (simple declarations -> `(tinfo, consumed)` or `-1`), `get_tinfo(ea)` (name at `ea` resolved as a type, else `None`) | `apply_tinfo`, `set_tinfo`, `guess_tinfo`, `get_idati*`, and any other attribute (no per-address type store) |
| `ida_pro` | `qvector` (+ typed aliases) and `qvector_*` helpers over lists, `qstring`, `qbytes` | every other attribute (C++-bound containers/memory/threading) |
| `ida_loader` | `get_input_file_path`, `retrieve_input_file_path`, `get_root_filename`, `get_path(PATH_TYPE_CMD)` (from `info.input_path`), `PATH_TYPE_CMD`/`PATH_TYPE_IDB`/`PATH_TYPE_ID0` | `PATH_TYPE_IDB`/`PATH_TYPE_ID0`, `get_idb_path`, file loading, plugin loading, database flags, file-offset mapping, others |
| `ida_frame` | — (`get_frame`, `get_frame_size/retsize/args_size`, `get_spd`/`get_effective_spd`/`get_sp_delta`/`get_stkpnt`, `build_stkvar_name`, ... are explicit stubs) | all: no stack-frame model |
| `ida_auto` | — (`auto_wait`, `auto_mark*`, `auto_cancel`, `auto_make_code`, ... are explicit stubs) | all: no auto-analysis queue |
| `ida_segregs` | — (`get_segreg`/`set_segreg`, `get_sreg`/`set_sreg`, `get/set/del_default_sreg_value`, ... are explicit stubs) | all: no segment-register model |
| `ida_offset` | — (`get_offset*`, `get_default_offset*`, `add/del_offset*`, `set_offset_flag`, ... are explicit stubs) | all: no offset model |
| `ida_netnode` | `BADNODE`; `netnode` class and `netnode_*` functions are explicit stubs | all: no netnode store |
| `ida_gdl` | — (`gen_flow_graph`, `gen_*_call_chart`, `create_graph_viewer`, `viewer_get_gli`, `new_graph_viewer`, `FlowChart`/`qflow_chart_t`/... are explicit stubs) | all: no flow-graph/GDL model |
| `ida_graph` | — (`create_graph_viewer`, `viewer_get_gli`, `gen_*`, `Graph`/`Node`/`Edge`/`GraphViewer` are explicit stubs) | all: no graph model |
| `ida_dbg` | — (`get_process_state`, `get/set_reg_val`, breakpoints, `step_into`/`step_over`/`continue_process`, `read/write_dbg_memory`, ... are explicit stubs) | all: no debugger session |

## Tests

`tests/python_bindings_lib.rs` runs the binary on generated
scripts against `examples/wasm/add.wasm`: an `idaapi` smoke
script (function list, `ida_hexrays.decompile`, `find_binary`,
heads/mnemonic/segment), an `idc` legacy smoke (`GetFunctionName`,
`NextHead`, `GetMnem`), an `idc.Demangle` host-demangler check
(`python_idc_demangle_uses_host_demangler`), a rename persisted through
`--save-project` and resolved again in a second run, loud
`NotImplementedError` behaviour, exit-code mirroring, and the
`ida_pro`/`ida_nalt`/`ida_typeinf`/segment/`add_cref` surfaces
(xref and segment rename also checked across a save/reload), import
and dunder-safe `__getattr__` across every `python/ida/*.py` module
(`python_all_shim_modules_import_and_dunder_safe`), the
`ida_enum`/`ida_loader`/new `idc` surfaces
(`python_enum_loader_and_idc_wrappers_on_wasm`), and the new
`ida_name`/`idautils` extras plus explicit raising stubs of the
unmodelled modules (`python_extras_and_stub_modules_on_wasm`).
