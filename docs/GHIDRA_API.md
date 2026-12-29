# Ghidra API support (`ghidra` Python shim under `--python`)

A PyGhidra/GhidraScript-shaped Python surface over the same broker
as the IDA shims (`docs/PYTHON_API.md`): no JVM, no Ghidra Project,
no JPype. The Rust host (`src/scripting/python_host.rs`) loads one
database, spawns `python3 -u -m dc_runner SCRIPT` with
`PYTHONPATH=python/`, and speaks JSON-lines verbs
(`info`, `list_functions`, `function_at`, `instruction_at`, `heads`,
`segments`, `segment_at`, `segment_by_name`, `set_segment_name`,
`add_segment`, `strings`, `names`, `imports`, `structs`, `xrefs_to`,
`xrefs_from`, `add_cref`, `del_cref`, `entry_points`, `decompile`,
`read_bytes`, `patch_bytes`, `msg`/`stdout`, `idc`, `ping`). The
`python/ghidra/` package is a pure-Python translation layer on
`dc_broker.call`; it adds no Rust verbs. `function_json` (via
`list_functions`/`function_at`) now carries `signature`, `params`
and DWARF/PDB `debug_locals`, which the adapter consumes directly.

```sh
decompilation-craft --python examples/ghidra_smoke.py --file examples/wasm/add.wasm
python3 -m py_compile python/ghidra/*.py \
    python/ghidra/program/*.py python/ghidra/program/model/*.py \
    python/ghidra/app/*.py examples/ghidra_smoke.py
```

## Research findings (upstream Ghidra, via `gh`, 2027-01-01)

All paths are in `NationalSecurityAgency/ghidra`; each `gh` call was
`timeout 30`-bounded. Account: `nihilus`.

| Surface | Upstream source | Finding |
|---|---|---|
| PyGhidra library | `Ghidra/Features/PyGhidra/README.md`, `.../src/main/py/README.md` | CPython (not Jython) via JPype against a Ghidra >= 12 install; `pip install pyghidra`. API in that README: `pyghidra.start(install_dir)`, `open_project()`, `program_context()`, `consume_program()`, `analyze(program)`, `ghidra_script()`, `transaction()`, `program_loader()`, `task_monitor()`. State is an explicit `Project`/`Program` object graph, not globals. |
| PyGhidra scripts | `Ghidra/Features/PyGhidra/ghidra_scripts/PyGhidraBasics.py` (`# @runtime PyGhidra`) | Inside a script, `currentProgram` is an injected global and Java objects are used Pythonically: `currentProgram.name`, `currentProgram.memory.blocks`, `from ghidra.program.flatapi import FlatProgramAPI`. |
| GhidraScript (Java) | `Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java` | Base class with `protected Program currentProgram` + `getState()`; scripts subclass and override `run()`. No separate Python class needed for that style. |
| Headless | `Ghidra/Features/Base/src/main/java/ghidra/app/util/headless/HeadlessAnalyzer.java`; launcher `Ghidra/RuntimeScripts/support/analyzeHeadless` | Headless mode imports into a Project, runs auto-analysis, then scripts. Our `--python` is the analogue minus Project/analysis phases: the DC loader analyses at load, before the script. |
| Decompiler Java API | `Ghidra/Features/Decompiler/src/main/java/ghidra/app/decompiler/DecompInterface.java` (`openProgram(Program)` L373, `decompileFunction(Function,int,TaskMonitor)` L769); `DecompileResults.java` (`getDecompiledFunction()`, `getErrorMessage()`) | Two-phase: open the program on the interface, then decompile per function; failures return a results object with an error message, they do not throw. |
| Function model | `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/listing/FunctionManager.java` (`getFunctionAt`, `getFunctionContaining`, `getFunctions(boolean)`, `getFunctions(Address,boolean)`) | `Function` has `getEntryPoint()`, `getName()`, `getBody()`. |
| Flat API | `Ghidra/Features/Base/src/main/java/ghidra/program/flatapi/FlatProgramAPI.java` | Convenience wrapper (`getFunctionContaining`, etc.) over `currentProgram`. |
| C/C++ decompiler | `Ghidra/Features/Decompiler/src/decompile/cpp/` (via `gh api .../contents/.../src/decompile`) | The decompiler core is C++ internally, wrapped by the Java `DecompInterface`/process; `gh search code ghidra_decompile` found no public C/C++ scripting API. There is no newer public C/C++ API to mimic — scripts target Java (GhidraScript) or, via JPype, the same Java API from CPython (PyGhidra). |

Design consequence: mimic the *script-facing* Java/PyGhidra surface
(`currentProgram`, managers, `DecompInterface`), not the C++
engine and not the Project/JVM lifecycle, none of which exist here.

## Mapping: Ghidra API -> DC equivalent -> status

Status: **implemented** = works over broker verbs today;
**partial** = works with a documented semantic difference;
**raises** = explicit `NotImplementedError` naming the entry point.

| Ghidra API | DC equivalent (`python/ghidra/`) | Status |
|---|---|---|
| Injected `currentProgram` global | `ghidra.currentProgram` (singleton `Program`; lazy, no broker call at import) | implemented |
| `pyghidra.start()` / JVM attach | — (no JVM; broker env `DC_PYTHON_BROKER=1` is set by `dc_runner`) | raises (informative `RuntimeError` from `dc_broker` outside `--python`) |
| `pyghidra.open_project(path, name, create)` | — (no Project model) | raises |
| `program_context` / `consume_program` + `program.release(consumer)` | `Program` is a context manager; `release()`/`close()` are no-ops (host owns DB lifetime) | partial |
| `openProgram(file)` (Project `openProgram`) | `ghidra.openProgram(path)` validates `path` against the host-loaded `--file` DB and returns `currentProgram`; a different file raises `RuntimeError` (one DB per process — restart the binary with `--file`) | partial |
| `pyghidra.analyze(program)` | `ghidra.analyze(program)` no-op returning `""` (loader already analysed) | partial |
| `pyghidra.ghidra_script(...)` | — (`--python SCRIPT` *is* the runner; for subclass style see `GhidraScript`) | raises |
| `pyghidra.transaction(...)` / `Program.startTransaction/endTransaction` | `ghidra.transaction(program, msg)` / `Program.transaction(msg)` context manager + `start/endTransaction` tokens: honest no-ops (broker mutations are immediate, rollback warns and undoes nothing); persistence only via `--save-project` (see PYTHON_API.md) | partial |
| `pyghidra.task_monitor(timeout)` / `TaskMonitor` | `ghidra.TaskMonitor`/`task_monitor(timeout)`: `isCancelled/cancel/checkCancelled` (raises `CancelledError`), message/progress/maximum, cooperative deadline | implemented |
| `program.getFunctionManager().getFunctions()` | `FunctionManager.getFunctions()` / `(bool)` (reversal exact) / `(AddressSetView\|range\|addr-iterable)` body-intersection filter / `(Address, bool)` starting-point, -> `list[Function]` (host `list_functions`) | implemented |
| `FunctionManager.getFunctionAt(addr)` | EXACT entry-point match over `list_functions`; `None` on miss (never a merely-containing function) | implemented |
| `FunctionManager.getFunctionContaining(addr)` | host `function_at` containing lookup, range-validated by construction | implemented |
| `Function.getEntryPoint()/getName()/getBody()` | same names; `getName(false)` accepted (no name spaces); body is an `AddressSetView` of inclusive ranges (host exclusive `end` minus one) with `contains/intersects/intersection/union` | implemented |
| `Function.getSignature()/getParameters()/getLocalVariables()` | `signature`, `params` and `debug_locals` are fields of `function_json` (from `list_functions`/`function_at`), not separate broker verbs; signature = `signature` verbatim (host duplicates `prototype`; synthesised `name()` only when both empty, labelled); parameters = populated `Parameter` objects (name/type string/index) whose `getDataType()` returns a `DataType` with name and resolved size (broker `structs` for named structs with components, primitives/arrays/pointers parsed from the prototype and `info` pointer width; `0` when undetermined; `None` when the type string is empty such as `...`), `getType()` keeps the raw type string; locals = populated `Variable` objects (names only) from `debug_locals` (`[]` when no debug-local names), with `Variable.getDataType() is None` (no type in payload) | partial |
| `Function.getCallingConventionName()`, `isThunk/isExternal/isLeaf/isVariadic()` | convention = DB-wide `info.calling_convention` (only value the host exposes) or `None`; leaf computed from instruction kinds, variadic from `...` in prototype, thunk/external documented `False` (no payload datum) | partial |
| `Function` pythonic attrs | `.name`, `.entry_point`, `.end`, `.size`, `.prototype` | implemented |
| `Function.setName(name[, source])` | `idc` verb `set_name` (host rename applied immediately and persisted as a function name); `source` ignored; updates the object's cached name, returns host bool; prototype text is not rewritten | partial |
| `Listing.setComment(addr, comment)`, `Instruction.setComment(comment)` | `idc` verb `set_cmt` (host applies immediately); one comment slot per instruction (`repeatable`/plate/pre/post/EOL all map to it); returns host bool; `Instruction` updates its cached comment and fresh listing reads see it | partial |
| `program.getListing()` instructions | `Listing.getInstructionAt/getInstructions(start,end)/getInstructionsInFunction` -> `Instruction` (`getAddress/getMnemonicString/getBytes/getFlowAddress/toString`, `.address/.mnemonic/.bytes/.target`) via `heads`+`instruction_at` | implemented |
| `program.getMemory().getBlocks()`, `block.getBytes(addr,n)` | `Memory.getBlocks()/getBlock(name\|addr)` (addr via `segment_at`), `MemoryBlock`/`.blocks` (PyGhidraBasics spelling), bytes via `read_bytes`; `MemoryBlock.getBytes(addr, bytearray)` and `Memory.getBytes(addr, bytearray)` Ghidra fill forms + `Memory.readBytes(addr, buf, off, len)` | implemented |
| `program.getSymbolTable()` | `SymbolTable.getAllSymbols()/getSymbols([name])/getSymbol(name)/getPrimarySymbol(addr)` over `names` verb (rebuilt per call so renames/labels are visible), type (`function`/`import`/`data`) cross-referenced from `list_functions`/`imports`; one symbol per address, no namespaces/secondary labels | partial |
| `SymbolTable.createLabel(addr, name[, source])` / `removeLabel` | `createLabel` delegates to `idc` `set_name` (one name per address: renames a function at its entry, else creates/renames a data symbol) and returns the resulting `Symbol`; `removeLabel` raises `NotImplementedError` (no label-deletion host operation) | partial |
| `program.getReferenceManager()` | `getReferencesTo/From(addr)` -> `Reference` (`fromAddress/toAddress/type/source`; type mapped from host xref codes 17/19/18/20/3, source `ANALYZED`, operand index 0 — none more modelled) via `xrefs_to`/`xrefs_from`; those payloads send only `frm`/`to`/`type`/`iscode` (no instruction `kind`), so extra `add_cref` codes outside the table stay `UNKNOWN(code)` | partial |
| `program.getExternalManager()` | `getExternalLocations([name])` from `imports` verb; `getExternalLibraries()` honestly `[]` and `getExternalLibrary(name)` honestly `None` (`model::Import` and the broker payload carry only `name`/`ea`, no library/module field) | partial |
| `program.getDataTypeManager()` | `getAllDataTypes()/getDataType(name)` -> `DataType` (name/length/components verbatim) via `structs` verb; `DataType` also holds name+size for prototype-parsed `Parameter` types | partial |
| `Address` arithmetic | `Address` (int subclass, offset + `MemorySpace`): `add/subtract/addWrap/subtractWrap/addNoWrap/subtractNoWrap/next/prev/compareTo` (cross-space raises), `getOffset/getMemorySpace/getAddressableUnitSize`, `toString([showSpace])`, `+`/`-` operators (addr-addr = int distance) | implemented |
| `program.getAddressFactory().getAddress(n)` | `AddressFactory.getAddress(int\|str)` / `getAddress(space, offset)` -> `ghidra.Address` (int subclass); `getDefaultAddressSpace()` returns the single `"ram"` space; other spaces raise `NotImplementedError` | implemented |
| `program.getName()/getExecutablePath()/getEntryPoint()` | via host `info`; also `.name` proxy (PyGhidra auto-getter) | implemented |
| `DecompInterface.openProgram(program)` | same name; validates + binds transport, returns `True` | implemented |
| `DecompInterface.decompileFunction(func, timeout, monitor)` (+ `PyGhidra`-style `decompile(func)`) | same names (monitor-in-timeout-slot accepted); pre-cancelled monitor short-circuits, elapsed > timeout returns an error result naming both (the synchronous broker call cannot be preempted); `backend=` is a DC extension kwarg | partial |
| `DecompileResults.getDecompiledFunction().getC()` / `getErrorMessage()` | same names; failures also set `.succeeded=False` instead of raising (Ghidra contract preserved) | implemented |
| `FlatProgramAPI` (`getFunctionContaining`, `getCurrentProgram`, ...) | `ghidra.FlatProgramAPI(program)` in `flatapi.py`: program/managers/listing/memory/symbol/reference/external/datatype/address-factory passthroughs, `getFunctionAt/Containing/Functions`, `getInstructionAt/Containing/Instructions`, `getSymbols/AllSymbols/Symbol/PrimarySymbol/GlobalSymbols`, `getDataTypes/DataType`, `getReferencesTo/From`, `getExternalLocations/Libraries`, `getBlocks/Block/Byte`, `getBytes` length+fill forms, `setComment`(+plate/pre/post/EOL), `createLabel`, `removeLabel` raises informatively, monitor/transaction passthroughs; `runScript` raises (no in-process runner) | partial |
| `GhidraScript` subclass + `run()` | `ghidra.GhidraScript` with `.currentProgram`/`.state`, `getState()`, `getMonitor()`, manager/helper passthroughs matching `FlatProgramAPI` (function/instruction/symbol/datatype/reference/external/memory/bytes/comment/label helpers), `toAddr()`, transactions, `log()` (broker `msg` verb)/`println()`, `__call__` -> `run()`; base `run()` and `askString/askYesNo/askChoice/askFile` raise informatively (headless, no dialogs) | partial |
| `ghidra.program.flatapi` / `ghidra.program.model.*` / `ghidra.app.decompiler` import paths | nested re-export shims (`python/ghidra/program/`, `python/ghidra/app/`) — same classes, upstream PyGhidra import spellings | implemented |
| Anything else on `ghidra.*` | module `__getattr__` raises `NotImplementedError` naming it | raises |

## Limits (inherited from the broker; see PYTHON_API.md)

- One database per process; `--file` is chosen at binary startup,
  so `openProgram(other_file)` cannot switch — by design here.
- `getFunctionAt` is exact-match and `getFunctionContaining` is
  the host range lookup — the two are no longer conflated. Function
  bodies are inclusive `AddressSetView`s (`end - 1`); `forward=False`
  reverses exactly.
- Decompile timeouts/monitors are structural only: the host call
  is synchronous and cannot be preempted, so an elapsed timeout or
  mid-call cancellation is reported via
  `DecompileResults.getErrorMessage()` after the call returns.
- Transactions are no-ops (broker mutations apply immediately;
  `commit=False` warns, it does not roll back). No ref-counting,
  bookmarks, namespaces, libraries, secondary labels, label removal,
  or per-function calling conventions (one DB-wide value).
  Comment and name mutations go through the generic `idc` verb:
  `setComment` writes the host's single comment slot per instruction
  (plate/pre/post/EOL are the same slot), `Function.setName`/`createLabel`
  use `set_name` (one name per address; at a function entry it renames
  the function). `getParameters()`/`getLocalVariables()` return
  populated `Parameter`/`Variable` objects from the `function_json`
  fields `params`/`debug_locals` (empty when the payload has none);
  `Parameter.getDataType()` now returns a `DataType` (name plus size
  from broker `structs` or the parsed prototype/`info` pointer width,
  `0` when undetermined, `None` only when the type string is empty),
  while `Variable.getDataType()` stays `None` because `debug_locals`
  carries names only. External imports carry only `name`/`ea`
  (`model::Import` has no library/module), so
  `getExternalLibraries()` is `[]` and `getExternalLibrary()` is
  `None` by design; reference payloads carry no instruction `kind`,
  so `Reference.getType()` exposes only the five mapped xref codes.
- Outside `--python` (plain `python3`), importing `ghidra` works
  but any broker query raises the `dc_broker` `RuntimeError`
  explaining the required mode. For offline tests, `Program(call=...)`
  accepts a stub transport with the same `call(verb, *args)` shape.

## Tests

`examples/ghidra_smoke.py` is the smoke script (list functions,
decompile the first, print instructions/blocks, `GHIDRA_SMOKE_OK`).
Run it with `--file examples/wasm/add.wasm`. The earlier session harness
`/tmp/opencode/ghapi_harness.py` was ephemeral scratch (136 assertions
passed when run) and is not in the tree. The adapter's integration
tests live in `tests/python_bindings_lib.rs` (skipped when the binary or
`python3` is unavailable): `python_ghidra_function_debug_locals` runs
the real `--python` binary against a saved project carrying
`debug_locals` and checks `Function.getLocalVariables()`;
`python_ghidra_surface_on_saved_project` runs another saved-project
fixture (prototype params, local struct, imports, data symbols, call
xref) through `Parameter`/`DataType`, `SymbolTable.getAllSymbols`/
`getSymbols`, `ReferenceManager`, `ExternalManager`,
`FlatProgramAPI`/`GhidraScript` helpers and the `idc`-backed
comment/name/label mutators. Transport-stubbed checks can use
`Program(call=...)` under plain `python3`; no external harness or test
file outside the tree is required.
