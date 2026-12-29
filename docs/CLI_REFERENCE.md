# CLI Reference

Every mode, flag and exit code in `src/main.rs`, derived from the `USAGE`
constant (lines 14-105) and the dispatch functions it calls (`run_dump`,
`run_dump_config`, `run_list_functions`, `run_disasm`,
`run_export_decompiled`, `run_export_pdf`, `run_print_decompiled`,
`run_load_plugin`, `run_list_plugins`, `run_idc`, `run_python`, `run_debug`,
`run_debug_gdb`, `run_mcp`, `run_gui`). Where
the code and the printed `USAGE` disagree, this reference follows the code and
says so (see [USAGE vs code discrepancies](#usage-vs-code-discrepancies)).
The verbatim `USAGE` text is reproduced in the [appendix](#appendix-verbatim-usage).

The binary is invoked as `decompilation-craft` in all synopses below.

## Parsing model (applies to every mode)

Argument parsing in `main()` is hand-rolled and exact-token based; there is no
argument-parser library and no `--flag=value` support anywhere.

1. **Help first.** If *any* argument is exactly `--help` or `-h`, the `USAGE`
   text is printed to stdout and the process returns success (exit 0),
   regardless of any mode flag also present — even if `--help` was meant as
   another flag's value.
1a. **MCP second.** If any argument is exactly `--mcp`, the MCP stdio
   server (`run_mcp`) runs immediately and exits with its code — before
   override/plugin-dir/header parsing and before mode dispatch (see
   [`--mcp`](#--mcp)). `--help`/`-h` (rule 1) still wins over it.
   **SigServer modes next:** `--sigserver-serve` (`run_sigserver_serve`) and
   `--sigserver-add` (`run_sigserver_add`) are checked immediately after `--mcp`,
   before override/plugin-dir/header/assembler parsing and mode dispatch.
2. **Mode dispatch by fixed priority, not argv order.** `main()` searches the
   whole argv (`position()`) in this order and runs the first mode found:
   `--dump-pseudocode`, `--dump-config`, `--list-functions`, `--disasm`,
   `--export-decompiled`, `--export-pdf`, `--print-decompiled`,
   `--load-plugin`, `--list-plugins`, `--idc`, `--python`, `--debug-run`,
   `--debug-gdb`. Only the first
   occurrence of the winning flag matters. If none is present, the GUI runs
   (see [GUI](#gui-default)).
2a. **Load overrides are parsed before dispatch.** `--isa`/`--format` are
    validated by `parse_overrides` immediately after the help check and
    before any mode runs (see [--isa / --format forcing](#--isa--format-forcing-headless-loads)):
    a missing value or an unknown id exits **2** in every mode, GUI
    fall-through included. `--help`/`-h` and `--mcp` are checked first, so
    they win even over an invalid override. The parsed values are stored
    once (`OVERRIDES`) and read only by the headless load helpers, never
    by the GUI loader.
2b. **`--plugin-dir`/`--header` are parsed next, before dispatch.**
    `parse_plugin_dirs`/`parse_header_files` collect every occurrence
    (stored once in `PLUGIN_DIRS`/`HEADER_FILES`): a missing or
    `--`-prefixed value exits **2**, as does a `--header` file with an
    unsupported extension (the error lists the supported ones). They are
    applied only by the headless modes (see
    [Plugin / LibMatch / PDB enrichment](#plugin--libmatch-pdb-enrichment-dump--export-modes));
    in GUI fall-through, either flag with no headless mode exits **2**
    (`--plugin-dir needs a headless mode ...` /
    `--header needs a headless mode ...`) — the GUI auto-loads default
    plugin directories and has its own header entry instead.
 2c. **`--assembler` is parsed next, before dispatch.**
     `parse_assembler_arg` reads every occurrence (last wins; `auto` clears),
     validates the value as printable ASCII of at most 64 bytes, and stores it
     once in `ASSEMBLER_ARG`: a missing/`--`-prefixed/invalid value exits **2**
     in every mode. It is applied in `load_database_with_state` after loading
     (see [`--assembler NAME`](#--assembler-name-headless-loads)); in GUI
     fall-through, having the flag exits **2** (`--assembler needs a headless
     mode ...`) — the GUI uses Options > Assembler override....
3. **Positional FILE is the token right after the mode flag**
   (`args.get(pos + 1)`), taken unconditionally — even if it starts with `-`
   or is another flag. Each headless mode has its own "needs a …" wording but
   the same behaviour: missing token ⇒ stderr message plus full `USAGE`,
   exit **2**. `--list-functions` and `--disasm` are the exception: they use
   `mode_file_arg`, which takes the token after the flag only when it does
   not start with `--`, and otherwise falls back to `--file FILE`.
4. **Value flags** are read with `opt_value(args, flag)`: the token after the
   *first* occurrence of the flag anywhere in the full argv (before or after
   the mode flag). A flag in last position has no value and is silently
   ignored (`None`), except where a default applies. Repeated value flags:
   first occurrence wins — except `--breakpoint`, `--plugin-dir` and
   `--header`, which are collected from every occurrence, and `--assembler`,
   whose last occurrence wins (`auto` clears).
5. **Boolean flags** (`--att`, `--ssa`, `--ir`, presence of `--export-json`)
   are detected by exact-token presence anywhere in argv.
6. **Filtered values:** callers for `--out`, `--export-dir` and
   `--export-json` discard a following token that starts with `--` and treat
   the flag as valueless. `--isa`/`--format` also filter, but strictly: a
   missing or `--`-prefixed value is a usage error (exit **2**), as is an
   unknown id. `--plugin-dir`/`--header` filter strictly the same way
   (missing/`--`-prefixed ⇒ exit **2**; `--header` also rejects unknown
   extensions at parse time). `--assembler` filters strictly and validates
   printable ASCII <= 64 bytes (missing/`--`-prefixed/invalid ⇒ exit **2**).
   In `--disasm`, `--addr` filters the same way (missing value
   ⇒ exit **2**) and `--count` must parse as decimal or `0x` hex (missing or
   unparseable ⇒ exit **2**). Other value flags (`--backend`, `--plugin`,
   `--libmatch`, `--pdb`, `--file`, `--arch`, `--save-project`, `--syntax`) do
   not filter, so `--backend --att` sets the backend to the string `--att`.
7. **Unknown flags are ignored** by headless modes, except `--isa`/`--format`
   with unknown ids, which are errors (rule 2a), `--assembler` with a missing/
   invalid value (rule 2c), and `--plugin-dir`/`--header`/`--assembler` in GUI
   fall-through, which are errors (rules 2b, 2c). In GUI
   fall-through other unknown flags are merely skipped when looking for
   the file (rule: first argument not starting with `-`).

## Exit codes

`main.rs` uses exactly three exit codes in headless modes (via
`std::process::exit(run_*())`); no path returns 1.

| Code | Meaning | Typical causes |
|---|---|---|
| 0 | Success | Mode completed; `--help`/`-h` printed; GUI window closed normally |
| 2 | Usage / argument error | Missing positional after a mode flag (usage printed to stderr); `--sigserver-add` wrong positional count (needs `KEY NAME [SIG]`); `--debug-run -`; unresolvable `--breakpoint` symbol; symbol breakpoint without `--file` (`--debug-gdb`); missing/unknown `--isa`/`--format` id; missing/`--`-prefixed or unsupported-extension `--plugin-dir`/`--header`, or either flag with no headless mode; missing/invalid `--assembler` value or `--assembler` with no headless mode; `--list-plugins` non-directory; `--list-functions`/`--disasm` load failure (usage printed) and every `--disasm` `--addr`/`--count` error |
| 3 | Runtime failure | Input load/parse failure (in `--dump-config` and the dump/export modes — note `--list-functions`/`--disasm` report load failures as 2 instead); plugin load failure; `--libmatch` read/parse failure; `--pdb` failure; output write failure (`--out`, `--export-dir`, `--export-json`, PDF, print); IDC script read/execution/save failure; debugger session failure; SigServer DB/TLS/bind configuration failure (`--sigserver-serve`) or DB/registration failure (`--sigserver-add`) |

The GUI is the exception: `run_gui` returns `()` and `.expect("failed to run
eframe")`s if the native window cannot start, so a startup failure panics
instead of producing 0/2/3.

## Shared input, backend and enrichment

### Input files

Formats accepted by the loaders (registry order in `formats::loaders()`,
`src/formats/mod.rs`): `archive`, `elf`, `vb6`, `dotnet`, `tpu`, `tp_exe`,
`ne`, `vxd`, `lx`, `pe`, `te`, `macho`, `ecoff`, `aout`, `bout`, `coff`,
`omf`, `pef`, `som`, `dex`, `apk`, `java`, `idb`, `ghidra`, `llvm-bitcode`,
`wasm`, `xcoff32`, `xcoff64`, `ihex`, `srec`, `tekhex`, `amiga-hunk`, `gb`,
`ines`, `raw` — plus `com`,
which is not in
`loaders()` but is dispatched by
extension and is accepted by `--format` (`format_ids()` = the registry ids
plus `com`). UPX-packed images are unwrapped before dispatch (see the user
guide). The shorter format list in `USAGE` is a summary, not the registry
(see [discrepancies](#usage-vs-code-discrepancies)). ISAs accepted by
`--isa` are the `isa::by_id` ids: `isa::names()` lists 105 canonical ids,
all with subset decoders (`grep -c '(stub)' src/isa/mod.rs` = 0 — the
former `arc`/`xtensa`/`hexagon`/`m16c`/`v850`/`tricore` stubs now decode);
`by_id` additionally accepts aliases such as `arm`, `mipsel`, `superh`,
`ebpf`. The `USAGE` ISA line is likewise a short summary (it now says
"105 registered processors with real subset decoders").

Two input mechanisms sit behind the file arguments:

- **`.dcproj` projects:** a path whose extension is exactly `dcproj` is
  loaded as a DecompilationCraft project (`project::load`), returning a
  `ProjectState` alongside the database. The state supplies the default
  backend (below).
- **stdin via `-`:** `load_database_with_state("-")` reads all of stdin. If
  the bytes start with `DCPROJ ` they are parsed as a project; otherwise they
  are handed to `formats::load` with no filename. This is used by
  `--dump-pseudocode`, `--export-decompiled`, `--export-pdf` and
  `--print-decompiled`, and indirectly (via `load_database`) by a `--file -`
  argument to `--load-plugin`, `--idc` and `--debug-gdb`. `--debug-run`
  explicitly rejects `-` (exit 2), and in GUI mode `-` is never selected as
  the file because it starts with `-`. (This contradicts the parenthetical
  in `USAGE`; see discrepancies.)

### `--isa` / `--format` forcing (headless loads)

```
decompilation-craft --dump-pseudocode FILE --isa ID --format ID
```

`--isa ID` and `--format ID` are parsed once in `main()` (`parse_overrides`)
and applied by `load_database_with_state`, i.e. by every headless load
(dump, dump-config, list-functions, disasm, the export/print modes, and
`--file` loads in load-plugin/idc/debug modes). Semantics, in
`formats::load_with` (`src/formats/mod.rs`):

- `--format ID` — tries that registry loader directly (`load_forced_format`):
  no magic detection, no UPX unwrap, no COM/VB-source/Java-source extension
  dispatch. The id is case-insensitive (lower-cased before lookup); `com`
  selects the extension-dispatched COM loader. An unknown id is an error
  naming the known ids (`format_ids()`).
- `--isa ID` — overrides the loader-detected ISA: every function's bytes
  (its segment span, or its current instruction bytes when it has none) are
  re-swept with the forced decoder (`force_isa`) *before* `finalize`
  annotates, discovers and decompiles, so the listing and pseudocode match
  the override. `db.isa`/`db.arch` are set from the decoder and a
  `[override] ISA forced to <id> (<name>)` load message is recorded. With
  `--format` the ISA override applies after the forced load; with a COM
  file it applies after the COM load.
- Validation happens before dispatch, in every mode: a missing value or a
  `--`-prefixed value ⇒ `{flag} needs a value`, exit **2**; an ISA id that
  `isa::by_id` rejects ⇒ `unknown --isa id '<id>' (known: <names ids>)`,
  exit **2**; a format id not in `format_ids()` (case-insensitive) ⇒
  `unknown --format id '<id>' (known: …)`, exit **2**. Only the first
  occurrence of each flag matters.
- Position is not enforced despite the `USAGE` wording "after FILE": the
  value is read by `opt_value`, i.e. the token after the flag's first
  occurrence anywhere in argv.
- GUI and projects ignore them in effect: the GUI loader
  (`app::open_path`) calls `formats::load` without overrides, and a
  `.dcproj`/`DCPROJ `-stdin input records
  `[override] --isa/--format ignored for project files` in its load
  messages when either flag was given. (Validation above still runs first.)

### `--assembler NAME` (headless loads)

```
decompilation-craft --dump-config FILE --assembler "LLVM / Clang 'as'"
decompilation-craft --dump-pseudocode FILE --assembler "MASM"
decompilation-craft --dump-config FILE --assembler auto
```

`--assembler NAME` is repeatable (last occurrence wins) and is parsed once in
`main()` (`parse_assembler_arg`, stored in `ASSEMBLER_ARG`), then applied by
`apply_assembler_precedence` in `load_database_with_state` after loading and
before any dump/export output — including `--dump-config`'s `"assembler"` JSON
field. Precedence:

1. `--assembler NAME` (CLI) — highest;
2. `assembler_override` in the persisted settings file (`$DC_SETTINGS`, else
   `$XDG_CONFIG_HOME/decompilation-craft/settings.txt`, else
   `$HOME/.config/decompilation-craft/settings.txt`, else
   `./.decompilation-craft-settings.txt`);
3. the format loader's auto-detected assembler.

`NAME` is trimmed and must be printable ASCII of at most 64 bytes; any custom
label is accepted. Recognized labels used by the detection signatures are
`"GNU AS"`, `"LLVM / Clang 'as'"`, `"MASM"`, `"NASM"`, `"FASM"`, `"TASM"`
(plus `(inferred)` suffixes for compiler-correlated guesses), but the override
is free text. `--assembler auto` (case-insensitive) clears both the CLI and
settings overrides so the loader's exact auto-detected label appears. A
missing/`--`-prefixed value or an invalid name exits **2**, as does
`--assembler` in GUI fall-through (the GUI uses Options > Assembler
override...). `.dcproj` files do not store an assembler label, so opening one
re-runs detection and then applies the same precedence.

### Backends

Advertised backend IDs (`decompilers::all()` in this order — menu name in
brackets; the `USAGE` Backends line lists the same minus `basic`):
`hexrays` [Hex-Rays style (pattern lifter), default], `ghidra` [Ghidra
style], `cpp` [C++ style], `java` [Java style], `kotlin` [Kotlin (JVM) style],
`scala` [Scala (JVM) style], `csharp` [C# / .NET
style], `vb6` [VB6 p-code style], `rust` [Rust style], `swift` [Swift style],
`objc` [Objective-C style], `dart` [Dart style], `go` [Go style],
`pascal` [Pascal/Delphi style; `delphi` accepted as an alias], `ada`
[Ada (GNAT) style], `basic` [BASIC style], `javascript`
[JavaScript (WASM)], `fortran` [Fortran style], `cobol` [COBOL style]. Resolution order in the dump/export modes:

1. `--backend ID` if given;
2. else the project state's backend, for `.dcproj`/`DCPROJ `-stdin inputs
   whose stored backend is non-empty;
3. else `hexrays`.

`main.rs` does not validate the ID; it is passed through to the decompiler
library, where `decompilers::by_id` maps `pascal`/`delphi` to the Pascal
backend and any unknown id to `hexrays`. `--load-plugin` ignores `--backend` and always re-decompiles with
hard-coded `hexrays`. `--idc` and the debug modes do not read `--backend`.
The `vb6` backend (`VbBackend`) dispatches databases whose isa is
`vb_pcode`, `vb6` or `vb5` and whose function has instructions to
`decompilers::pcode` (stack simulation over the `vb_pcode` sweep, in
`src/decompiler/bytecode/pcode.rs`); all other bodies fall through to the
native `frontends::vb6` style frontend — verified live via
`--dump-pseudocode FILE --backend vb6 --isa vb_pcode`.
The `javascript` backend (`JavaScriptBackend`) routes real wasm bodies
(`db.isa` `wasm`/`webassembly`, `db.format` `wasm`, or wasm mnemonics) to
`decompilers::webasm` and restyles its C-like lines through
`frontends::javascript`; non-wasm functions use `canonical_lines` with the
same JS restyler. The default `hexrays` backend still dispatches wasm
bodies directly to `decompilers::webasm`.

### Plugin / LibMatch / PDB enrichment (dump & export modes)

`--dump-pseudocode`, `--export-decompiled`, `--export-pdf` and
`--print-decompiled` share the same loading pipeline, in this order:

1. Load the database (above), then apply each `--header FILE` in order
   (`apply_header_files`, dispatched by extension). A header that fails
   to parse warns on stderr (`--header {file}: {e} (continuing without
   it)`) and the dump continues — unlike `--pdb`, whose failure is fatal.
   (Unknown extensions are rejected earlier, at parse time with exit 2.)
   Failure to load the database itself ⇒ stderr message, exit 3.
2. `--plugin-dir DIR` (repeatable): `apply_plugin_dirs` loads
   `*.dcplugin` manifests from each `DIR` (`load_manifest_dir`) before
   `--plugin`; messages go to stderr.
3. `--plugin FILE.so`: load via `load_plugin_dispatch` — PE DLLs (detected
   by `MZ` + `PE\0\0` signature, not by extension) go through the Wine shim,
   everything else is loaded natively. Success ⇒ `[Plugin] loaded {name}` on
   stderr; failure ⇒ `[Plugin] load failed: {e}`, exit 3.
4. `--libmatch SIGLIST`:
   read-to-string, `libmatch::parse_db`, then `libmatch::apply(&mut db, &sigs)`;
   apply messages go to stderr. Read or parse failure ⇒ `--libmatch: {e}`,
   exit 3.
5. `--pdb FILE`: `symbols::apply_pdb_file(&mut db, path)`; messages to
   stderr, failure ⇒ `--pdb: {e}`, exit 3.
6. `host.init_all(&ctx)` messages, then
   `plugins::redecompile_with_plugins(&host, &mut db, &backend)` messages,
   then `db.load_messages` — all to stderr. The dump/export payload itself
   goes to stdout or files, so stderr is safe to discard for clean output.

Exit codes for this section in all four modes: **3** on any failure above,
**0** on success of the mode itself.

## GUI (default)

```
decompilation-craft [FILE]
```

With no mode flag, `run_gui` opens the native eframe window
(`DecompilationCraft`, 1440×900). The file opened is the *first* argument not
starting with `-`; further positionals are ignored, and dash-prefixed tokens
(unknown flags included) never count as the file — so `-` selects no file.
With no file, the app starts on the demo database; with one, it calls the
same `open_path` the GUI's own Open action uses. Exit 0 when the window
closes normally; failure to create the window panics (see Exit codes).

## `--dump-pseudocode FILE [--backend ID] [--att] [--ssa] [--ir] [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]`

Dumps every function to stdout: pseudocode (or SSA/IR), then the instruction
listing, then optionally an AT&T-syntax section. Diagnostics go to stderr.

Stdout layout:

- Header: `; {title} ({format}, {arch}) backend={backend}`.
- Per function: a blank line, then `=== {name} @ {addr:X} ===`, then exactly
  one of:
  - `--ssa`: SSA listing from `ssa::lift_to_ssa` + `ssa::format_ssa`
    (takes precedence over `--ir` if both are given);
  - `--ir`: the pre-SSA IR from `decompilers::decompile_ir`, rendered by
    `format_ir`: a header `ir <name> @ <0xADDR>`, one `<block>:` header per
    (non-empty-named) block (`<block>: ; <0xADDR>` when the block has an
    address), then one line per statement — `dst = src;` (assign/store),
    `dst = phi(args);`, `ret = target(args);` / `target(args);` (call),
    `if (cond) goto target;` / `goto target;` (branch), and `return v;` /
    `return;` — with `Nop` statements omitted; a function with no
    statements prints `  ; (no statements)`;
  - default: each pseudocode line via `line.plain()`.
- `; listing`, then one line per instruction:
  `  {addr:08X}  {bytes_hex:<47} {mnemonic-and-operands}{  comment}`.
- `--att` (or the undocumented alias `--syntax att`, exact lowercase value;
  any other `--syntax` value is ignored): a `; disassembly (AT&T)` section.
  On x86-family databases (`x86_64`, `i386`, `i486`, `i586`, `pentium`) each
  instruction is converted with `to_att_ins`; on other ISAs the original
  mnemonic/operands are printed unchanged. This section is independent of
  `--ssa`/`--ir`.

Exit: **2** if no FILE token follows the flag; **3** on load, plugin, LibMatch
or PDB failure; **0** otherwise.

## `--dump-config FILE`

```
decompilation-craft --dump-config FILE
```

Prints one line of JSON describing the loaded database to stdout — no
plugin/LibMatch/PDB enrichment and no `--backend` handling (the emitted
`backend_default` is hard-coded to `"hexrays"`). `--isa`/`--format` forcing and the assembler precedence (`--assembler` >
settings `assembler_override` > loader detection) apply, as in every headless
load. The object has the keys `arch`,
`format`, `isa`, `compiler`, `assembler`, `calling_convention` (the latter
three JSON `null` when absent), `backend_default`, `functions` (one
`{"name", "addr": "0x…", "end": "0x…", "prototype", "instructions",
"lines"}` object per function, counts being instruction and pseudocode
line counts), `segments` (one `{"name", "addr", "size", "executable"}`
object per segment, `size` = materialised byte length), `imports`
(import names only) and `types` (one `{"name", "size", "fields":
[{"type", "name", "offset"}]}` object per `Database::local_types` entry;
reconstructed PDB TPI layouts appear when the PDB is resolved during load,
e.g. beside a PE — the separate `--pdb FILE` flag is not honoured here).

Exit: **2** if no FILE token follows the flag; **3** on load failure
(message only, no `USAGE`); **0** otherwise.

## `--list-functions FILE [--file FILE]`

```
decompilation-craft --list-functions FILE
decompilation-craft --list-functions --file FILE
```

Prints one line per function, sorted by address:
`0x<addr lowercase hex>\t<name>\t<size>`. The file is taken from the token
after the flag, or from `--file` when that token is absent or starts with
`--` (`mode_file_arg`). No enrichment; `--isa`/`--format` forcing applies.

Exit: **2** if no file can be determined, and — unlike the dump/export
modes — also **2** (with `USAGE` on stderr) if the file fails to load;
**0** otherwise.

## `--disasm FILE [--addr 0xADDR] [--count N] [--file FILE]`

```
decompilation-craft --disasm FILE [--addr 0xADDR] [--count N]
```

Disassembles a single function: one line per instruction,
`0x<addr>\t<bytes hex>\t<mnemonic and operands>\t<InstrKind debug>`.
`--addr SPEC` selects the function: an address spec is parsed by
`parse_hex` (trim; `0x`/`0X` ⇒ hex, else decimal `u64`, else bare hex) and
must fall inside a function; otherwise SPEC is tried as a function name.
Without `--addr` the entry function's listing is printed (entry `0` or an
entry outside every function falls back to the lowest-address function).
`--count N` limits the number of instructions (decimal or `0x` hex;
default: all). The file follows `mode_file_arg` as in `--list-functions`
(`--file` fallback). No enrichment; `--isa`/`--format` forcing applies.

Exit: **2** for a missing file, a missing/invalid `--addr` (including an
address in no function), a missing/invalid `--count`, a database with no
functions, or a load failure (each with `USAGE` on stderr — `--count` is
validated before the file is loaded); **0** otherwise.

## `--export-decompiled FILE [--out OUT.c] [--export-dir DIR] [--export-json [OUT.json]] [--backend ID] [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]`

Renders the whole database once (`export_db_decompiled_text`), then writes
each requested output independently, in the order `--out`, `--export-dir`,
`--export-json`. Combinations are allowed; a failure aborts immediately with
exit **3** (earlier outputs already written stay written; later ones are not
attempted).

- `--out OUT.c` — write the full text to one file; stderr
  `[*] wrote {out}`. Value filtered if it starts with `--`.
- `--export-dir DIR` — `create_dir_all`, then one file per function named
  `{sanitized}_{addr:X}.c` (sanitised = function name with every char that is
  not ASCII alphanumeric, `_` or `-` replaced by `_`; empty becomes `func`),
  each starting with `/* {name} @ {addr:#X} */` followed by the function's
  plain pseudocode lines; plus `all.c` containing the full text. Stderr
  `[*] wrote {n} functions to {dir}`.
- `--export-json [OUT.json]` — write `export_db_decompiled_json` output.
  The value is optional despite the `USAGE` synopsis: a bare `--export-json`
  (last token, or followed by another `--flag`) defaults to
  `decompiled.json` in the working directory. Stderr `[*] wrote {path}`.
- **No output flag at all** (or every output flag valueless): the full
  decompiled text is printed to stdout instead of a file.

`--backend`, `--libmatch`, `--pdb`, `--plugin` behave as in
[Shared input, backend and enrichment](#shared-input-backend-and-enrichment).
Exit: **2** missing FILE; **3** any load/enrichment/write failure; **0**
success.

## `--export-pdf FILE [--out OUT.pdf] [--backend ID] [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]`

Loads and decompiles via the shared `load_decompiled_db` helper, renders the
full text with `export_db_decompiled_text`, splits it into lines, and writes
a PDF titled `{title} - all functions` via `pdf::write_pdf`. `--out`
defaults to `decompiled.pdf` (also when `--out` is valueless or followed by
another `--flag`). Success ⇒ stderr `[*] wrote {out} ({n} lines)`, exit 0.
Write failure ⇒ `--export-pdf: {e}`, exit 3; missing FILE ⇒ exit 2. Flags
such as `--export-dir`, `--export-json`, `--ssa`, `--att` have no effect in
this mode.

## `--print-decompiled FILE [--backend ID] [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]`

Like `--export-pdf` but sends the rendered text (title
`{title} - all functions`) to the printing subsystem
(`print::print_text`) instead of a file or stdout; there is no `--out`
option in this mode (a stray `--out` is simply ignored). Success ⇒ stderr
`[*] printed {title}`, exit 0. Print failure ⇒ `--print-decompiled: {e}`,
exit 3; missing FILE ⇒ exit 2.

## `--load-plugin FILE.so [--file DB]`

```
decompilation-craft --load-plugin FILE.so [--file DB]
```

Headless plugin exerciser. The positional is the plugin path (PE DLL ⇒ Wine
shim, otherwise native; see `load_plugin_dispatch`). `--file DB` optionally
loads a database first; without it the demo database is used, so the plugin
lifecycle can be exercised with no binary at hand.

All output in this mode goes to **stdout** — including the load-failure
message, unlike the dump/export modes. Sequence:

1. `[Plugin] loaded {name}` or `[Plugin] load failed: {e}` (the latter
   exits 3; a `--file` load failure exits 3 before the plugin is touched).
2. `host.init_all(&ctx)` messages.
3. Per plugin: `[Plugin] {name} agree() -> {ok}`.
4. Per plugin: every line returned by `host.run_plugin(name)`.
5. `redecompile_with_plugins(..., "hexrays")` messages (backend hard-coded;
   `--backend` is not read in this mode).
6. If the database has a first function:
   `=== {name} @ {addr:X} (after plugin hooks) ===` followed by its plain
   pseudocode lines.

`--libmatch`/`--pdb` are not honoured here (`--plugin-dir` is: manifests are
applied before the positional plugin). Exit: **2** missing plugin FILE;
**3** DB or plugin load failure; **0** success.

## `--list-plugins [DIR]`

```
decompilation-craft --list-plugins [DIR]
```

Lists `*.dcplugin` manifests in `DIR` (the token after the flag, or `.`
when absent or `--`-prefixed): one `name<TAB>version<TAB>entry<TAB>manifest`
line per manifest (`PluginHost::list_manifests`), stdout, exit **0**. A
missing/non-directory `DIR` ⇒ stderr message plus `USAGE`, exit **2**.
No database is loaded and no other flag is read in this mode.

## `--debug-run FILE [--breakpoint main|0xADDR]...`

```
decompilation-craft --debug-run FILE [--breakpoint main|0xADDR]...
```

Headless local debug session (`debugger::headless_session`). `FILE` is used
twice — loaded as a database (for breakpoint-symbol resolution and the
expected load base, the minimum segment address or 0) and passed as the
executable path to the session — which is why `-` is rejected up front with
`--debug-run needs a real executable path`, exit 2.

`--breakpoint` is repeatable; every occurrence is collected. Each spec is
resolved in this order:

1. `parse_hex(spec)` — trims whitespace; `0x`/`0X` prefix ⇒ hex; otherwise a
   decimal `u64` parse; otherwise a bare-hex parse. (So `4096` is decimal
   4096, while `1A00` falls through to hex.)
2. A function name via `db.function_by_name(spec)`.
3. The literal `entry`, if `db.entry != 0`.

Anything else ⇒ `unknown breakpoint {spec}` on stderr, exit 2. If no
`--breakpoint` is given at all, one default breakpoint is synthesized:
function `main` if present, else `entry` if nonzero, else none.

Session output lines go to stdout (exit 0); a session failure prints
`[debug] {e}` to stderr (exit 3). Database load failure is exit 3.

## `--debug-gdb HOST:PORT [--arch x86_64|aarch64] [--breakpoint 0xADDR]... [--file DB]`

```
decompilation-craft --debug-gdb HOST:PORT [--arch x86_64|aarch64] [--breakpoint 0xADDR]...
```

Headless session against a GDB stub at `HOST:PORT`
(`debugger::headless_gdb_session`). The positional is the stub address, not
a file; omitting it ⇒ `--debug-gdb needs HOST:PORT` plus usage, exit 2.

- `--arch ID` — target architecture, default `x86_64`. `USAGE` advertises
  `x86_64|aarch64`; `main.rs` passes the value through unvalidated.
- `--file DB` — *implemented but omitted from the `USAGE` synopsis.* Loads a
  database solely to resolve symbol breakpoints. Loading is best-effort:
  `load_database(...).ok()` means a missing/unreadable `--file` silently
  degrades to "no database" rather than exiting 3.
- `--breakpoint SPEC...` — repeatable, resolved as in `--debug-run`
  (hex first, then function name, then `entry`) but with different failure
  modes: a non-hex spec with no database ⇒
  `symbol breakpoint '{spec}' needs --file <binary>`, exit 2; a non-hex spec
  that resolves to nothing in the loaded database ⇒
  `unknown breakpoint {spec}`, exit 2. Unlike `--debug-run` there is **no**
  default breakpoint when none is given.

Session lines go to stdout (exit 0); failure prints `[gdb] {e}` to stderr
(exit 3).

## `--idc SCRIPT.idc [--file DB] [--save-project OUT]`

```
decompilation-craft --idc SCRIPT.idc [--file DB]
```

Runs an IDC script (`idc::run_script_capturing` over a `DatabaseIdcHost`)
against a database: `--file DB` if given, otherwise the demo database. The
script file itself is read with `read_to_string` (failure ⇒
`{path}: {e}`, exit 3).

Stdout, in order:

1. Lines captured from the script's own output.
2. Recorded renames: `[IDC] rename 0x{addr:X} -> {name}`.
3. Recorded comments: `[IDC] comment 0x{addr:X}: {text}`.
4. If `--save-project OUT` was given (implemented but omitted from the
   `USAGE` synopsis): the recorded renames/comments are first applied to the
   database, the project is saved with a default `ProjectState`, and
   `[IDC] saved project {out}` is printed. A write failure prints
   `[IDC] save failed: {e}` to stderr and exits 3 immediately — before the
   script result below is reported. A valueless trailing `--save-project`
   is silently skipped.
5. The script's result value, formatted with `format_value`, as the last
   stdout line.

Exit: **2** if no script token follows the flag; **3** on script read/write
failure, `--file` load failure, or script execution error (`{e}` on stderr);
**0** only when the script returns `Ok`. Note the save in step 4 happens
*before* the result is checked, so a failing script still leaves a saved
project behind when `--save-project` is used.

## `--python SCRIPT.py [--file DB] [--save-project OUT] [--python-dir DIR] [-- ARGS...]`

```
decompilation-craft --python SCRIPT.py [--file DB]
                    [--save-project OUT.dcproj] [--python-dir DIR]
                    [-- ARGS...]
```

Runs an IDAPython script (`run_python` → `scripting::python_host`, a
subprocess broker — no embedded interpreter; see [PYTHON_API.md](PYTHON_API.md))
against `--file DB` if given, otherwise the demo database. The script token
must not start with `--` and must name an existing file. `--python-dir DIR`
overrides the shim-directory lookup (`$DC_PYTHON_DIR`, `<exe>/python`,
`<exe>/../python`, `<exe>/../../python`, `./python`, source tree — the
first candidate containing `dc_runner.py` wins); arguments after `--` become
the script's `sys.argv[1:]`. `--save-project OUT` writes the (possibly
renamed/commented) database afterwards — including after a script failure,
matching `--idc` — printing `[python] saved project {out}` (a write failure
prints `[python] save failed: {e}` to stderr and exits 3 immediately).
Exit: **2** if no (non-`--`) script token follows the flag; **3** if the
script file does not exist, on `--file` load failure, shim-dir lookup
failure, save failure, or script failure (`[python] {path} failed` on
stderr); **0** on a clean script exit (or `SystemExit(0)`).

## `--help` / `-h`

```
decompilation-craft --help
```

Prints the `USAGE` text verbatim to stdout and exits 0. `-h` is an
undocumented alias (only `--help` appears in `USAGE`); both are checked
before every other mode, and presence anywhere in argv wins over everything.

## `--mcp`

```
decompilation-craft --mcp
```

Runs the MCP (Model Context Protocol) stdio server (`run_mcp` →
`mcp::McpServer::serve_stdio`): JSON-RPC 2.0, one message per line on
stdin/stdout, all logs to stderr, clean exit **0** on stdin EOF. Checked
immediately after `--help` and before `--isa`/`--format` validation,
`--plugin-dir`/`--header` parsing and mode dispatch, so a stray invalid
override cannot block it (but `--help` anywhere still wins). Load a file
with the `dc_load` tool; see [MCP.md](MCP.md) for the tool list.

## `--sigserver-serve [BIND]` and `--sigserver-add KEY NAME [SIG]`

```
decompilation-craft --sigserver-serve [BIND] [--sigserver-bind ADDR]
                        [--sigserver-db DIR] [--sigserver-token TOKEN]
                        [--sigserver-cert PEM --sigserver-key PEM]
decompilation-craft --sigserver-add KEY NAME [SIG] [--sigserver-db DIR]
                        [--sigserver-team TEAM] [--sigserver-user USER]
                        [--sigserver-personal] [--sigserver-metadata META]
```

Both modes are checked immediately after `--mcp` (and after
`--decompiler-option` validation, as with every mode). Full protocol,
storage, auth, environment and TLS details are in
[SIGSERVER.md](SIGSERVER.md).

- `--sigserver-serve`: `BIND` defaults to `127.0.0.1:8765`; positional
  `BIND` applies only when `--sigserver-bind` is absent. The token comes
  from `--sigserver-token TOKEN` or, if absent, the
  `DECOMPILATIONCRAFT_SIGSERVER_TOKEN` environment variable (an empty
  value counts as unset). `--sigserver-cert` and `--sigserver-key` must
  be given together and enable rustls TLS. On success it prints
  `[SigServer] serving ...` to stderr and runs until signalled; DB/TLS/
  bind errors print `--sigserver-serve: ...` to stderr and exit **3**.
- `--sigserver-add`: `KEY` is text or `0x`-prefixed hex bytes hashed
  with SHA-256; `SIG` is optional and defaults to an empty prototype.
  Two or three positionals are accepted; any other count prints
  `--sigserver-add needs KEY NAME [SIG]` plus `USAGE` and exits **2**.
  Defaults are team `public`, user `anonymous`, shared team storage;
  `--sigserver-personal` needs a named `--sigserver-user` and writes
  `users/<team>/<user>.jsonl`. Success prints
  `[SigServer] registered ...` to stdout and exits **0**; DB or
  registration errors exit **3**.

## Flag coverage matrix

All 48 distinct `--` flags in `src/main.rs` (verified by grepping `"--…"`
literals; the bare `"--"` string in `starts_with("--")` checks is not a
flag), plus the `-h` short alias:

| Flag | Kind | Modes | Section |
|---|---|---|---|
| `--help`, `-h` | mode (alias pair) | all (checked first) | [`--help`](#--help--h) |
| `--dump-pseudocode` | mode | — | [`--dump-pseudocode`](#--dump-pseudocode-file---backend-id---att---ssa---ir---libmatch-siglist---pdb-file---plugin-fileso) |
| `--dump-config` | mode | — | [`--dump-config`](#--dump-config-file) |
| `--list-functions` | mode | — | [`--list-functions`](#--list-functions-file---file-file) |
| `--disasm` | mode | — | [`--disasm`](#--disasm-file---addr-0xaddr---count-n---file-file) |
| `--export-decompiled` | mode | — | [`--export-decompiled`](#--export-decompiled-file---out-outc---export-dir-dir---export-json-outjson---backend-id---libmatch-siglist---pdb-file---plugin-fileso) |
| `--export-pdf` | mode | — | [`--export-pdf`](#--export-pdf-file---out-outpdf---backend-id---libmatch-siglist---pdb-file---plugin-fileso) |
| `--print-decompiled` | mode | — | [`--print-decompiled`](#--print-decompiled-file---backend-id---libmatch-siglist---pdb-file---plugin-fileso) |
| `--load-plugin` | mode | — | [`--load-plugin`](#--load-plugin-fileso---file-db) |
| `--list-plugins` | mode | — | [`--list-plugins`](#--list-plugins-dir) |
| `--mcp` | mode (checked after `--help`, before all parsing/dispatch) | — | [`--mcp`](#--mcp) |
| `--idc` | mode | — | [`--idc`](#--idc-scriptidc---file-db---save-project-out) |
| `--python` | mode | — | [`--python`](#--python-scriptpy---file-db---save-project-out---python-dir-dir----args) |
| `--debug-run` | mode | — | [`--debug-run`](#--debug-run-file---breakpoint-main0xaddr) |
| `--debug-gdb` | mode | — | [`--debug-gdb`](#--debug-gdb-hostport---arch-x86_64aarch64---breakpoint-0xaddr---file-db) |
| `--backend ID` | value | dump, export-decompiled, export-pdf, print-decompiled | [Shared](#backends) |
| `--att` | boolean | dump | [`--dump-pseudocode`](#--dump-pseudocode-file---backend-id---att---ssa---ir---libmatch-siglist---pdb-file---plugin-fileso) |
| `--syntax att` | value alias for `--att` | dump (undocumented) | [`--dump-pseudocode`](#--dump-pseudocode-file---backend-id---att---ssa---ir---libmatch-siglist---pdb-file---plugin-fileso) |
| `--ssa` | boolean | dump | [`--dump-pseudocode`](#--dump-pseudocode-file---backend-id---att---ssa---ir---libmatch-siglist---pdb-file---plugin-fileso) |
| `--ir` | boolean | dump | [`--dump-pseudocode`](#--dump-pseudocode-file---backend-id---att---ssa---ir---libmatch-siglist---pdb-file---plugin-fileso) |
| `--isa ID` | value (validated; exit 2 if missing/unknown) | every headless load (ignored in effect by GUI/`.dcproj`) | [--isa / --format forcing](#--isa--format-forcing-headless-loads) |
| `--format ID` | value (validated; exit 2 if missing/unknown) | every headless load (ignored in effect by GUI/`.dcproj`) | [--isa / --format forcing](#--isa--format-forcing-headless-loads) |
| `--addr SPEC` | value (exit 2 if valueless/invalid) | disasm | [`--disasm`](#--disasm-file---addr-0xaddr---count-n---file-file) |
| `--count N` | value (exit 2 if valueless/invalid) | disasm | [`--disasm`](#--disasm-file---addr-0xaddr---count-n---file-file) |
| `--libmatch SIGLIST` | value | dump, export-decompiled, export-pdf, print-decompiled | [Shared](#plugin-libmatch-pdb-enrichment-dump-export-modes) |
| `--pdb FILE` | value | dump, export-decompiled, export-pdf, print-decompiled | [Shared](#plugin-libmatch-pdb-enrichment-dump-export-modes) |
| `--plugin FILE.so` | value | dump, export-decompiled, export-pdf, print-decompiled | [Shared](#plugin-libmatch-pdb-enrichment-dump-export-modes) |
| `--plugin-dir DIR` | repeatable value (exit 2 if valueless, or with no headless mode) | dump, export-decompiled, export-pdf, print-decompiled, load-plugin | [Shared](#plugin-libmatch-pdb-enrichment-dump-export-modes) |
| `--header FILE` | repeatable value (exit 2 if valueless/unknown extension, or with no headless mode) | every headless load (dump-config/list/disasm included, via the load helpers) | [Shared](#plugin-libmatch-pdb-enrichment-dump-export-modes) |
| `--assembler NAME` | repeatable value, last wins (`auto` clears; exit 2 if missing/invalid, or with no headless mode) | every headless load (via `load_database_with_state`) | [`--assembler NAME`](#--assembler-name-headless-loads) |
| `--decompiler-option KEY=VALUE` | repeatable value (exit 2 if missing/invalid, or with no headless mode) | headless dump/export modes | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-serve [BIND]` | mode (checked right after `--mcp`) | SigServer | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-add KEY NAME [SIG]` | mode (checked right after `--mcp`; 2 or 3 positionals, `SIG` defaults empty) | SigServer signature registration | [`--sigserver-serve` / `--sigserver-add`](#--sigserver-serve-bind-and---sigserver-add-key-name-sig) |
| `--sigserver-bind ADDR` | value | sigserver-serve | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-db DIR` | value | sigserver-serve, sigserver-add | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-token TOKEN` | value | sigserver-serve | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-cert PEM` | value | sigserver-serve | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-key PEM` | value | sigserver-serve | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-team TEAM` | value | sigserver-add | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-user USER` | value | sigserver-add | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-personal` | boolean | sigserver-add | [USAGE appendix](#appendix-verbatim-usage) |
| `--sigserver-metadata META` | value | sigserver-add | [USAGE appendix](#appendix-verbatim-usage) |
| `--out OUT` | value | export-decompiled, export-pdf (default `decompiled.pdf`) | [export-decompiled](#--export-decompiled-file---out-outc---export-dir-dir---export-json-outjson---backend-id---libmatch-siglist---pdb-file---plugin-fileso), [export-pdf](#--export-pdf-file---out-outpdf---backend-id---libmatch-siglist---pdb-file---plugin-fileso) |
| `--export-dir DIR` | value | export-decompiled | [export-decompiled](#--export-decompiled-file---out-outc---export-dir-dir---export-json-outjson---backend-id---libmatch-siglist---pdb-file---plugin-fileso) |
| `--export-json [OUT.json]` | optional value | export-decompiled (default `decompiled.json`) | [export-decompiled](#--export-decompiled-file---out-outc---export-dir-dir---export-json-outjson---backend-id---libmatch-siglist---pdb-file---plugin-fileso) |
| `--file DB` | value | load-plugin, idc, debug-gdb (undocumented there); list-functions, disasm (documented fallback for the positional) | [load-plugin](#--load-plugin-fileso---file-db), [`--idc`](#--idc-scriptidc---file-db---save-project-out), [debug-gdb](#--debug-gdb-hostport---arch-x86_64aarch64---breakpoint-0xaddr---file-db), [`--list-functions`](#--list-functions-file---file-file), [`--disasm`](#--disasm-file---addr-0xaddr---count-n---file-file) |
| `--save-project OUT` | value | idc (undocumented in `USAGE`), python | [`--idc`](#--idc-scriptidc---file-db---save-project-out), [`--python`](#--python-scriptpy---file-db---save-project-out---python-dir-dir----args) |
| `--python-dir DIR` | value | python | [`--python`](#--python-scriptpy---file-db---save-project-out---python-dir-dir----args) |
| `--arch ID` | value | debug-gdb (default `x86_64`) | [debug-gdb](#--debug-gdb-hostport---arch-x86_64aarch64---breakpoint-0xaddr---file-db) |
| `--breakpoint SPEC` | repeatable value | debug-run, debug-gdb | [debug-run](#--debug-run-file---breakpoint-main0xaddr), [debug-gdb](#--debug-gdb-hostport---arch-x86_64aarch64---breakpoint-0xaddr---file-db) |

## USAGE vs code discrepancies

Documented here so nobody has to rediscover them; the code wins in every case.

1. `--syntax att` is accepted by `--dump-pseudocode` as an alias for `--att`
   but does not appear in `USAGE`. Only the exact value `att` counts.
2. `-h` works as a help alias but is not listed in `USAGE`.
3. `--idc` implements `--save-project OUT`, absent from the `USAGE` synopsis
   line for `--idc`.
4. `--debug-gdb` implements `--file DB` (for symbol breakpoints), absent
   from its `USAGE` synopsis. Consequently its breakpoints are not limited
   to `0xADDR` as shown: function names and `entry` also resolve when
   `--file` loads successfully — and a `--file` that fails to load is
   silently ignored rather than reported.
5. `--export-json` is shown with a mandatory `OUT.json`; in code the value
   is optional and defaults to `decompiled.json`.
6. The closing `USAGE` line says `FILE may be '-' to read stdin
   (dump/debug/export modes need a real path)`. In code, stdin works for
   dump and all three export/print modes (and for `--file -` in
   load-plugin/idc/debug-gdb); only `--debug-run` rejects `-`. GUI mode
   never selects `-` as a file at all.
7. `--ir` used to be a stub printing `; IR dump not available (no IR
   lifter)`; it now prints the real pre-SSA IR (see
   [`--dump-pseudocode`](#--dump-pseudocode-file---backend-id---att---ssa---ir---libmatch-siglist---pdb-file---plugin-fileso)).
8. In `--load-plugin` the plugin load/failure messages go to stdout; in
   every other mode they go to stderr.
9. The `USAGE` Formats and ISAs lines are summaries: the format line now
   names every loader group (`ar archives`, `a.out/b.out`, `Turbo Pascal
   EXE/TPU`, `Dalvik DEX`, `iHex/S-record/TekHex`, `Amiga/GB/iNES`,
   `bitcode`) except `te`, `wasm` and the XCOFF variants by name, and the
   ISA line states 105 registered processors with real subset decoders
   (0 `(stub)` labels). The registries (`formats::loaders()`/`format_ids()`,
   `isa::names()`/`by_id`) are authoritative; the `--isa`/`--format` error
   messages enumerate them.
10. `USAGE` says forcing flags are accepted "after FILE"; in code the value
    is found anywhere in argv (first occurrence wins), and validation runs
    even for GUI fall-through — so an unknown `--isa` id prevents the GUI
    from starting (exit 2), while a valid one is simply ignored there.
11. `--list-functions` and `--disasm` report a load failure as exit 2 with
    `USAGE`, where `--dump-config` and the dump/export modes use exit 3
    with the bare message.
12. The `USAGE` Backends line omits `basic`, although
    `decompilers::all()`/`by_id` include it (and the GUI menu lists it);
    `basic` works wherever `--backend` is read.

## Appendix: verbatim `USAGE`

The exact text printed by `--help`/`-h` (and appended to stderr on missing
positional arguments):

```
DecompilationCraft - IDA Pro + Ghidra style decompiler/debugger look-alike

USAGE:
  decompilation-craft [FILE]                  GUI (demo database when no FILE)
  decompilation-craft --dump-pseudocode FILE [--backend ID] [--att] [--ssa] [--ir]
                        [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]
  decompilation-craft --dump-config FILE
  decompilation-craft --list-functions FILE [--file FILE]
  decompilation-craft --disasm FILE [--addr 0xADDR] [--count N] [--file FILE]
  decompilation-craft --export-decompiled FILE [--out OUT.c] [--export-dir DIR]
                        [--export-json OUT.json] [--backend ID]
                        [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]
  decompilation-craft --export-pdf FILE [--out OUT.pdf] [--backend ID]
                        [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]
  decompilation-craft --print-decompiled FILE [--backend ID]
                        [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]
  decompilation-craft --load-plugin FILE.so [--file DB] [--plugin-dir DIR]...
  --plugin-dir DIR (repeatable; also on --dump-pseudocode, --export-decompiled,
                        --export-pdf and --print-decompiled) load *.dcplugin manifests
                        from DIR before --plugin. The GUI instead auto-loads
                        $DC_PLUGIN_PATH, ./plugins and <exe-dir>/plugins at startup.
  --header FILE    (repeatable; headless dump modes) load a header/source file
                        after the binary, dispatched by extension (.h/.hh/.hpp/
                        .hxx/.c/.cpp/.cc/.cxx, .cs, .pas/.pp/.inc, .ads/.ada,
                        .go, .rs): its types, prototypes and constants are
                        applied before decompilation. A file that fails to
                        parse warns and the dump continues; an unknown
                        extension exits 2 listing the supported ones.
  decompilation-craft --list-plugins [DIR]      list *.dcplugin manifests in DIR (default \".\")
  decompilation-craft --idc SCRIPT.idc [--file DB]
                        [--save-project OUT.dcproj] run an IDC script against
                        DB, or the demo database when --file is omitted
  decompilation-craft --python SCRIPT.py [--file DB]
                        [--save-project OUT.dcproj] [--python-dir DIR]
                        [-- ARGS...] run a Python script against IDA's
                        Python API (idaapi/idautils/idc/ida_* shims in
                        python/); see docs/PYTHON_API.md
  decompilation-craft --debug-run FILE [--breakpoint main|0xADDR]...
  decompilation-craft --debug-gdb HOST:PORT [--arch x86_64|aarch64]
                        [--breakpoint 0xADDR]...
  decompilation-craft --mcp       MCP (Model Context Protocol) server over
                        stdio: JSON-RPC 2.0, one message per line on
                        stdin/stdout, logs to stderr. Load a file with
                        the dc_load tool. See docs/MCP.md.
  decompilation-craft --sigserver-serve [BIND] [--sigserver-bind ADDR]
                        [--sigserver-db DIR] [--sigserver-token TOKEN]
                        [--sigserver-cert PEM --sigserver-key PEM]
                        SigServer: multi-user/team signature server
                        (headless; IPv4/IPv6, default 127.0.0.1:8765).
                        --sigserver-cert/--sigserver-key enable rustls TLS.
                        See docs/SIGSERVER.md.
  decompilation-craft --sigserver-add KEY NAME [SIG] [--sigserver-db DIR]
                        [--sigserver-team TEAM] [--sigserver-user USER]
                        [--sigserver-personal] [--sigserver-metadata META]
                        register a signature in the local DB; KEY is text
                        or 0x-prefixed hex bytes hashed with SHA-256.
  decompilation-craft --help
  --decompiler-option KEY=VALUE (repeatable; headless modes)
                        set a decompiler option for this run:
                        max_instructions_per_function, jumptable_recovery,
                        simplify_passes, goto_folds, dwarf_macro_names,
                        dwarf_locals_as_params, file_line_comments,
                        indent_width, eliminate_unreachable_code,
                        integer_format (best|hex|dec), brace_style (own|same),
                        comment_style (cpp|c), max_jump_table_entries.
                        In the GUI use Options > Decompiler options.
  --assembler NAME (repeatable; headless dump/export modes)
                        override the detected assembler label (recognized
                        presets: \"GNU AS\", \"LLVM / Clang 'as'\", \"MASM\",
                        \"NASM\", \"FASM\", \"TASM\"; any printable ASCII name
                        <= 64 chars is allowed). \"auto\" clears the override
                        to show auto-detection. Precedence: --assembler >
                        Settings override > loader detection. In the GUI
                        use Options > Assembler override...

Backends: hexrays (default), ghidra, cpp, java, kotlin, scala, csharp, vb6, rust, swift, objc, dart, go, pascal (delphi), ada, javascript, fortran, cobol
Formats: ELF, PE/DLL, Mach-O, COFF/ECOFF/XCOFF, a.out/b.out, NE, LX/LE,
      VxD, Turbo Pascal EXE/TPU, COM, .NET (CLR), Java class/jar, Dalvik DEX, VB6,
      UPX-packed, IDA/Ghidra databases, ar archives, iHex/S-record/TekHex,
      Amiga/GB/iNES, bitcode, raw
ISAs: 105 registered processors with real subset decoders (x86-64/i386,
      AArch64/AArch32, ARM/Thumb, RISC-V, MIPS, PowerPC, SuperH, AVR8,
      MC68000, PDP-11, JVM, CIL, VB p-code, and more).
FILE may be `-` to read stdin (dump/debug/export modes need a real path).

Headless loads accept forcing flags after FILE (GUI and .dcproj
projects ignore them):
  --isa ID       force ISA registry id (e.g. x86_64, aarch64, rv64):
                 re-sweeps every function with that decoder before
                 annotation/discovery/decompilation
  --format ID    force format registry id (e.g. elf, pe, macho, raw,
                 com): tries that loader directly, skipping detection
```
