# DecompilationCraft — User Guide

This guide describes the GUI as it is implemented in `src/gui/app.rs` (plus the
headless modes in `src/main.rs`). Menu, toolbar, button, and dialog labels
are quoted **exactly** as they appear in the UI. Where a label promises more
than the current code does, that is called out explicitly rather than
documented as a working feature.

DecompilationCraft is an IDA Pro- and Ghidra-style disassembler and
pseudocode decompiler look-alike, not Hex-Rays, IDA Pro, or Ghidra
themselves (see **Help → About DecompilationCraft**).

## 1. Starting and opening files

Ways to open a binary:

- **File → Open binary...** — native file dialog, then the file is loaded.
- Toolbar **Open** (hover text: `Open binary (ELF/PE/Mach-O/COFF/ECOFF/a.out/raw)`).
- Drag and drop a file onto the window.
- From the command line: `decompilation-craft FILE` opens the GUI on `FILE`.
  With no file argument the GUI starts on the curated demo database
  (`main`, `check_license`, `decode_payload`, `copy_user_input`, `_start`,
  starting on `check_license`).
- **File → Open demo database** — resets the app to that demo database
  (discards the current database and session state).

A `.dcproj` file given to **Open binary...** (or dropped, or passed on the
command line) is opened as a project instead — see §13.

### Supported formats

Loaders are tried in registry order (`loaders()` in `src/formats/mod.rs`:
archive, ELF, VB6, .NET, Turbo Pascal TPU, Turbo Pascal EXE, NE, VxD, LX/LE,
PE, TE, Mach-O, ECOFF, a.out, b.out, COFF, OMF, PEF, SOM, Dalvik DEX, APK,
Java, IDA database, Ghidra database, LLVM bitcode, WebAssembly, XCOFF32,
XCOFF64, Intel HEX, S-Record, Tektronix HEX, Amiga, Game Boy, iNES, raw —
plus `.COM` dispatched by extension); anything unrecognised falls back to the
raw-binary loader. The
`--help` format line is a shorter summary of this registry. The loaders
are:

- **ELF** — 32- and 64-bit, both byte orders; `PT_LOAD` segments, sections,
  symtab/dynsym, PLT relocations; PowerPC64 ELFv1 (big-endian) resolves
  `.opd` function descriptors, ELFv2 is little-endian (`ppc64le`).
- **PE** — sections, exports, imports via the IAT, CodeView RSDS PDB path
  (resolved automatically beside the executable).
- **Mach-O** — 64-bit segments and symtab.
- **COFF** — object and executable files, symbol table.
- **OMF** — 16- and 32-bit Intel Relocatable Object Module Format records
  (THEADR/LHEADR, LNAMES, SEGDEF/GRPDEF, LEDATA/LIDATA, MODEND entry);
  segments keep their names/classes/declared sizes and bytes, laid out
  from synthetic `0x400000`; fixups and symbol records are not applied.
- **PEF** — classic Mac OS `Joy!peff` containers (PowerPC or CFM-68K):
  section headers/name table and section bytes as segments, loader
  imports, main entry and export key/symbol tables; pattern-initialised
  data stays packed and relocations are not applied.
- **SOM** — HP-UX SOM (PA-RISC) headers, auxiliary headers (exec aux),
  space/subspace dictionaries as segments and the symbol dictionary;
  fixups, relocations and dynamic loader tables are not parsed.
- **ECOFF** — MIPS/Alpha magic, file/section headers, entry from the a.out header.
- **a.out** — classic 32-byte exec header, nmagic, nlist symbols.
- **b.out** — GNU BFD `b.out` (Intel i80960); exposed as a raw segment with
  symbols/strings — there is no i960 decoder.
- **Archive** — Unix `ar` archives (`.a`); members are loaded through the
  registry and merged (nested archives included; thin archives are not
  recognised).
- **NE** — 16-bit New Executable (MZ stub + NE header; OS/2 vs Windows
  target OS, module flags, expected Windows version, segment table,
  entry/stack CS:IP, resident/non-resident names, module references and
  entry ordinals, per-segment relocations with safe internal 16-bit
  offset fixups applied, and Windows/OS/2 resource summaries; selector
  and movable-segment relocation targets and resource payloads are not
  resolved).
- **LX/LE** — OS/2 Linear Executable (object table).
- **VxD** — LE-header Windows virtual device drivers (registry entry
  before generic LX/PE).
- **MS-DOS .COM** — selected by `.com` extension, loaded at `0x100`.
- **TE** — UEFI Terse Executable (`VZ` header); sections become segments
  and the entry point gets a swept `start` function (the header's
  base-relocation and debug directories are not walked).
- **XCOFF32/XCOFF64** — AIX object/executable files, big-endian PowerPC
  (magics `0x01DF`/`0x01F7`); functions from csect/`DT_FCN`/`C_FCN`/`C_LABEL`
  symbols, undefined externals as imports.
- **LLVM bitcode** — `.bc` files (plain or wrapper-headed): a container
  walk reports the module (version, triple, source file, producer, type
  count, function records/names) as placeholder functions at synthetic
  spaced addresses. Instruction records are stepped over, not decoded —
  there is no LLVM IR decode.
- **WebAssembly** — `.wasm` (magic + version 1): type/import/function/
  table/memory/global/export/start/code/data sections, function names from
  the `name` custom section when present (else `func$N`), code bodies
  addressed by file offset and decoded with the Wasm decoder; data
  segments are counted/reported, not materialised.
- **Intel HEX** — `.hex`/`.ihex` ASCII records (`:LLAAAATT[DD..]CC`, types
  00–05) mapped at their absolute addresses, merged across gaps; entry
  from a type 03/05 record. A bad checksum is a load error naming its
  line. No architecture is carried, so x86-64 decoding is assumed
  (headless `--isa` can override it).
- **Motorola S-Record** — `.srec`/`.s19`/`.s28`/`.s37` (`S` records,
  S0/S1/S2/S3/S5/S7/S8/S9) mapped likewise, x86-64 assumed; per-line
  checksum validation and the S5 record-count check are enforced.
- **Tektronix HEX** — Extended Tektronix HEX (`.tekhex`/`.thx` records)
  mapped at their absolute addresses.
- **Amiga** — AmigaDOS `HUNK_HEADER` load-module executables (code/data/
  bss hunks; `HUNK_UNIT`/`HUNK_LIB` rejected).
- **Game Boy** — `.gb`/`.gbc` cartridge ROMs (Nintendo-logo and
  header-checksum checked; banks 0/1 mapped).
- **iNES** — NES ROMs (`NES\x1A` header, PRG/CHR sizes, mapper-agnostic
  fixed `$8000` window; no mapper emulated).
- **UPX** — packed images are detected and unpacked natively in pure
  Rust (`src/unpackers/upx.rs`: NRV2B/NRV2D/NRV2E in LE32/8-bit/LE16
  widths, plus LZMA method 14 via `decompress_upx_lzma` /
  `src/unpackers/lzma.rs`), falling back to a system `upx -d` when native
  unpacking fails.
- **IDA databases** — `.idb`/`.i64` (IDA0/1/2 magic, incl. ZIP-packed
  containers holding `.id0`/`.id1`/`.nam`/`.til`) import as a raw database
  with extracted strings; full B-tree restore is not implemented.
- **Ghidra databases** — `.gzf` files import the same way (strings + raw bytes).
- **Java** — `.class` (constant pool, methods, `Code`) and `.jar`
  (stored entries and DEFLATED (ZIP method 8) entries, inflated via
  `src/formats/inflate.rs` under a per-entry size cap; entries over the
  cap or failing inflate are reported, not parsed), plus `.java` sources
  by path. Example: `examples/java/Hello.java`
  (a `Hello` class with `helper` and `main`) loads as a source database.
- **APK** — Android packages (ZIP with a root `AndroidManifest.xml` or
  `classes*.dex` entry); DEX entries load through the DEX loader at
  64 MiB strides and the manifest is summarised.
- **Go** — Go binaries load through their host format (ELF/PE/Mach-O).
  When the loader found no real symbols (every function is a `sub_*`
  placeholder), `finalize` recovers functions from `runtime.pclntab`
  (`src/formats/go_pclntab.rs`, `find_pclntab_offset`): matching `sub_*`
  functions are renamed to the pclntab names, missing ones are swept and
  added (text-relative addresses are rebased onto the executable
  segment), and a `[gopclntab] recovered <n> functions …` load message
  records where the `pcHeader` was found.
- **VB6** — PE files with VB indicators are scanned for p-code procedures
  (validated VB5 header walk, with best-effort and bounded p-code sweep
  fallbacks); `.bas`/`.frm`/`.cls`/`.vbp` sources load by path.
- **.NET** — PE files with a CLR directory parse ECMA-335 metadata
  (#Strings/#US/#Blob/#~) and disassemble CIL method bodies.
- **Raw binary** — fallback loader, loaded at `0x400000`.

On load, function-less images get a single empty synthetic function at the
entry address so the views stay usable. The first function shown is
`main` if present, else the entry function, else the first function.
Renames, retypes, and breakpoints from any previous file are cleared.

## 2. Window layout

Top to bottom:

- **Menu bar:** `File`, `Edit`, `Jump`, `Search`, `View`, `Debugger`,
  `Options`, `Windows`, `Plugins`, `Help`.
- **Toolbar row:** `Open`, `Decompile`, view selectors (`Pseudocode`,
  `Listing`, `Hex`, `SSA`), debugger buttons (`Run`, `QEMU`, `Step into`,
  `Step over`, `Step out`), the `Intel`/`AT&T` syntax selector, a
  `backend: <name>` label, a `<n> functions` label, and on the right a
  `Windows ▾` menu plus the theme-cycle button.
- **Central views** with tabs `Pseudocode-A`, `IDA View-A`, `Hex View-1`,
  `SSA View` (and the current `0xADDR name` at the right).
- **Left dock** — `Functions` / `Imports` / `Strings` / `Xrefs` (§4).
- **Right dock** — Local Types, Debug locals, Selection, and the
  (default-open) `Debugger` collapsing header (§4, §9).
- **Output** pane at the bottom (§4), and a **status bar** showing
  `format | arch`, compiler/assembler/ABI, current function, selected
  address/identifier, `| backend <id>`, `| debug: <status>`, and the
  status message at the right.

The **Windows** menu (and the toolbar `Windows ▾` menu) toggles the three
docks with checkboxes labelled exactly:

- `Functions / Symbol Tree`
- `Output`
- `Data Type Manager + Debugger`

All three are shown by default.

## 3. Views: Pseudocode, Listing, Hex, SSA

Switch views with the central tabs (`Pseudocode-A`, `IDA View-A`,
`Hex View-1`, `SSA View`), the toolbar selectors (`Pseudocode`, `Listing`,
`Hex`, `SSA`), the **View** menu (`Pseudocode-A (F5 decompile)`,
`IDA View-A (listing, Tab)`, `Hex View-1`, `SSA View`), or the keyboard
(`Tab`, `F5` — §16). The **View** menu also has a `Syntax colouring`
checkbox.

- `Tab` cycles **Pseudocode → Listing → SSA → Pseudocode**; from **Hex**
  it goes to **Pseudocode**. (The README's one-line "Tab toggles
  pseudocode/listing" is a simplification of this cycle.)
- `F5` (toolbar `Decompile`, hover `Re-run the backend (F5)`) re-runs the
  current backend on the current function. The View-menu item
  `Pseudocode-A (F5 decompile)` both switches to Pseudocode and decompiles.

### Pseudocode-A

Syntax-highlighted pseudocode for the current function. Clicking an
identifier highlights it everywhere in the view and syncs the listing
selection to that line's address. Double-clicking an identifier opens
**Rename** (§6). Hovering a call target that is a known function shows
`<name> @ 0x<ADDR> (double-click: go)` — but in this view a double-click
on an identifier is wired to rename, not to go; to jump to a call target,
double-click its operands in the Listing view instead (§3, Listing).

### IDA View-A (Listing)

One row per instruction: breakpoint gutter, debugger RIP marker (`->`) on
the stopped instruction, address, hex bytes, mnemonic and operands, and
any comment. Clicking a mnemonic/operands selects that address and syncs
the pseudocode line; **double-clicking operands with a target jumps to
that target**. Clicking the gutter toggles a breakpoint (§9).

### Hex View-1

Sixteen bytes per row (hex + ASCII) for the segment containing the
current function; shows `no segment for this function` when there is none.
Clicking a byte selects its address and syncs the pseudocode line.

The view follows the debugger RIP: on a stop it prefers the segment
containing RIP (so a stop in another segment still lands in view), shows
a `RIP 0x<ADDR>` label, marks the RIP row with `->`, highlights the RIP
instruction's bytes, and scrolls once to the RIP row — the Hex view is
not switched away from on a stop.

### SSA View

The SSA form lifted from the current function (`no function selected`
when there is none). The same form is available headless with `--ssa`.

## 4. Functions, Imports, Strings, and the side panes

The left dock is titled `Functions` and has four tabs:

- **Functions** — a `filter` text field (case-insensitive match on the
  displayed name or the hex address), `Address`/`Size` column headers,
  and one row per function (`0x<ADDR>  <name>`; hover shows
  `<name> size <n> bytes`). Single- or double-clicking a row selects and
  decompiles that function.
- **Imports** — one row per import (`<addr-or-empty>  <name>`). Clicking
  an import counts call sites targeting it, logs `[xref] <name>: <n> call sites`
  to Output, and sets the status to `<name>: <n> xrefs`. It does not jump.
- **Strings** — one row per string (`0x<ADDR>  "<text>"`, text truncated
  to 48 characters). Clicking logs `[string] 0x<ADDR>` and, if some
  function references that string (`rip_target`), selects that function.
- **Xrefs** — the cross-references browser for the current cursor address
  (selected listing/hex address, else the selected pseudocode line, else
  the current function entry). The header reads
  `Cross-references 0x<ADDR> <name>` and the pane lists `Xrefs to 0x<ADDR> (<n>)`
  and `Xrefs from 0x<ADDR> (<n>)`; rows show
  `0x<FROM>  <kind>  -> 0x<TO>  <name>`. "To" covers decoded instruction
  branch/call targets, RIP-relative data reads, and script-added
  `Database::extra_xrefs`; "from" lists outgoing refs (all instructions in
  the function when the target is a function entry, else the single
  instruction at that address). Clicking a row jumps to the referenced
  source/target address (switching function when it lies in one); refresh
  it after moving the cursor. **View → Cross-references** opens this dock
  tab directly. The computation is safe on an empty database.

The right dock (`Data Type Manager + Debugger`) contains:

- **Local Types** — recovered local types and fields (`<name> (<size> bytes)`,
  `+<off>  <type> <field>`), or `no local types`.
- **Debug locals** — DWARF/PDB locals of the current function, or
  `none (no DWARF/PDB locals)`; plus a `LibMatch: <name> (<module>)` line
  when a LibMatch/library match is recorded for the function.
- **Selection** — for the identifier clicked in Pseudocode: `name: <ident>`,
  `type: <guessed-type>`, `occurrences here: <count>`, and a
  `Rename (N)` button. With nothing selected it shows
  `click an identifier in the pseudocode`.
- **Debugger** — see §9.

The bottom **Output** pane has `Clear` and `Copy` buttons and is
stick-to-bottom; load messages, plugin logs, IDC output, and debugger
events all appear there.

## 5. Navigation and search

- **Jump → Jump to address... (Ctrl+G)** (or `Ctrl+G`) — dialog
  `Jump to address` with the label `Address (hex or decimal):`.
  Enter or `Go` jumps to the first function containing the address
  (the dialog is prefilled with the currently selected listing address
  when opened by keyboard). An address in no function logs
  `[!] address 0x<ADDR> is not in any function`.
- **Jump → Next function** / **Previous function** — move through the
  function list, wrapping around at both ends.
- **Search → Find in pseudocode... (Ctrl+F)** (or `Ctrl+F`) — dialog
  `Find in pseudocode`; Enter or `Find next` searches the current view's
  lines from the selected line onwards (wrapping), highlights matches,
  and reports `found at line <n>` or `not found` in the status bar.
- **Search → Find next** — repeats the last search.
- **Search → Find bytes... (Ctrl+Shift+F)** (or `Ctrl+Shift+F`) — dialog
  `Find bytes` with a `Pattern (hex bytes; ?? = wildcard, e.g. 48 8B ?? 05):`
  field and an `ASCII text (?? = wildcard)` checkbox. Hex mode accepts
  contiguous or space/comma-separated hex bytes with `??` wildcards
  (same parser/matcher as MCP `dc_search_bytes`: `src/mcp.rs`); ASCII mode
  converts the trimmed ASCII text to bytes and treats `??` as a byte
  wildcard. `Find` scans segment bytes in segment order and jumps to the
  first match (`jump` to the containing function, else selects the
  mapped data address), logging `[*] Found bytes at 0x<ADDR> (<segment>)`
  and setting status `found bytes at 0x<ADDR>`. No match reports
  `bytes not found` / shows `pattern not found` in the dialog; invalid
  patterns keep the dialog open with the parse error inline.

## 6. Renaming and retyping

Both operations act on the identifier selected by clicking it in
Pseudocode-A (the Selection pane shows it).

**Rename** — any of:

- `N` with no modifiers held,
- double-clicking the identifier in Pseudocode-A,
- **Edit → Rename (N)**,
- the `Rename (N)` button in the Selection pane.

This opens the `Rename identifier` dialog (`Rename <original> to:`).
Enter or `OK` applies a non-empty, changed name. If the identifier is a
function name (current function, a known function, or an import) the
rename is database-wide; otherwise it is a per-function variable rename
keyed by the function address. It logs `[rename] <old> -> <new>`.

**Retype** — select an identifier, then any of:

- `Y` with no modifiers held,
- **Edit → Retype variable (Y)**.

This opens the `Retype variable` dialog (`Type for <var>:`, prefilled
with the existing retype or `int`); Enter or `OK` applies the type to
that variable in that function and logs `[retype] <var> -> <type>`.

Renames and retypes are saved in projects (§13).

## 6a. Patching raw bytes

**Edit → Patch bytes...** opens the `Patch bytes` dialog:

- `Address (hex or decimal):` — prefilled with the selected listing/hex
  address, else the current function entry.
- `Hex bytes (contiguous or space/comma separated, optional 0x prefix):` —
  validated by the same parser and segment bounds checks as MCP
  `dc_patch_bytes` / Python `patch_bytes` (shared helpers in
  `src/mcp.rs`: contiguous `"909090"`, separated `"90 90 90"`, optional
  `0x`). `Apply patch` (or Enter from either field) writes the bytes into
  the containing segment and closes the dialog; errors stay inline in the
  dialog and set status `patch failed: <error>`.
- The dialog shows the current `ISA: <isa> | Assembler: <label>` and the
  honest note `No instruction encoder is available in this build; enter
  raw instruction bytes to patch.` This tree has no assembler encode path
  (no `src/assembler*` or `disassembly::assemble`), so there is no
  `Assemble` action and the assembler label is informational only.
- A successful patch re-decodes overlapping instructions in affected
  functions, recomputes the pseudocode, moves the cursor to the patched
  address, logs `[*] Patched <n> byte(s) at 0x<ADDR> in <segment>` (plus
  ` (unchanged)` when bytes already matched), and sets status
  `patched <n> bytes at 0x<ADDR>`. A changed byte sets the modified flag,
  shown as `| modified` in the status bar; it clears on open/save project.
  Persist patched bytes with **File → Save project (.dcproj)...** (§13).
  There is no undo/redo for patches.

## 7. Decompiler backends

Select the backend under **Options → Decompiler backend:** (the toolbar
shows the current one as `backend: <name>`; the status bar shows
`| backend <id>`). Switching re-decompiles the current function
immediately. In menu order, with their CLI ids:

| Menu label | CLI id |
|---|---|
| `Hex-Rays style (pattern lifter)` | `hexrays` (default) |
| `Ghidra style` | `ghidra` |
| `C++ style` | `cpp` |
| `Java style` | `java` |
| `Kotlin (JVM) style` | `kotlin` |
| `Scala (JVM) style` | `scala` |
| `C# / .NET style` | `csharp` |
| `VB6 p-code style` | `vb6` |
| `Rust style` | `rust` |
| `Swift style` | `swift` |
| `Objective-C style` | `objc` |
| `Dart style` | `dart` |
| `Go style` | `go` |
| `Pascal/Delphi style` | `pascal` (`delphi` accepted as an alias) |
| `Ada (GNAT) style` | `ada` |
| `BASIC style` | `basic` |
| `JavaScript (WASM)` | `javascript` |
| `Fortran style` | `fortran` |
| `COBOL style` | `cobol` |

All backends share one IR and one SSA form; the language styles are
output flavours over it, not separate object-format parsers (there is no
Delphi/GNAT binary parsing; `src/decompiler/microcode.rs` is a
Hex-Rays-style typed microcode engine over our IR, not Hex-Rays microcode). The
exception is VB p-code: with the `vb6` backend, a database whose isa is
`vb_pcode`, `vb6` or `vb5` decompiles through `bytecode::pcode` (stack
simulation over the `vb_pcode` sweep) instead of the `frontends::vb6`
flavour used for native bodies. An
unknown backend id falls back to `hexrays`. When opening a `.dcproj`,
the saved backend is restored unless `--backend` is given on the command
line.

The menu lists all 19 backends from `decompilers::all()`; the
`--help` Backends line omits `basic`. `delphi` is accepted as an alias
for `pascal`.

## 8. AT&T syntax toggle (x86 only)

- **View → AT&T syntax (x86)** — checkbox shown **only** for x86
  databases (`x86_64`, `i386`, `i486`, `i586`, `pentium`).
- Toolbar selector labelled `Intel` or `AT&T` (hover:
  `Toggle Intel/AT&T x86 syntax`) — present in the toolbar regardless,
  but the AT&T conversion is only applied to those x86 ISAs; on other
  ISAs flipping it has no visible effect.
- Headless: `--att` (also `--syntax att`) adds an AT&T listing section
  in `--dump-pseudocode`.

## 9. Debugger

Two backends share the same GUI panes: a native per-OS backend selected
at compile time in `src/debuggers/debugger.rs` — Linux **ptrace**
(`src/debuggers/debugger_linux.rs`), Windows Debug API (`src/debuggers/debugger_win.rs`),
macOS Mach (`src/debuggers/debugger_macos.rs`, best-effort and unverified on a
Mac), and a stub elsewhere (`src/debuggers/debugger_stub.rs`) — and the portable
**QEMU gdbstub** backend (§10).

### Launching and running

- **Debugger → Launch (open ELF first)**, toolbar `Run`
  (hover `Launch/continue under ptrace`), or `Run/Continue` in the
  Debugger pane. `Run`/`Run/Continue` launch when nothing is attached
  and continue otherwise.
- Launch requires a real file to be open (the demo database has no
  process): otherwise it logs
  `[debug] open a real ELF file first (the demo database has no process)`.
  Existing breakpoints are applied, converted by the load bias.
- **Debugger → Attach by PID...** — dialog `Attach by PID` (`PID:` field,
  `Attach` button; its helper text still says "Linux ptrace backend").
  Attaches via `Debugger::attach` on the native backend, applies the
  current breakpoints, and reports status `attached pid <pid>`.
- **Continue** is in the **Debugger** menu; stepping buttons exist in
  the Debugger menu, the toolbar (`Step into`, `Step over`, `Step out`;
  these act only while attached), and the Debugger pane.
  - *Step into / over / out* — on the ptrace backend these are real
    step-into, step-over, and step-out operations.
  - *On the gdbstub backend:* Step over places a temporary breakpoint
    at the resume address (caller hint via `note_call_return`, else a
    local decode at pc) and continues there, falling back to a plain
    single-step; Step out does the same at the current frame's return
    address, also falling back to a plain single-step.
  - On every stop the listing/pseudocode selection moves to the stopped
    RIP (load-bias-adjusted), switching function if needed.
- **Debugger → Detach** detaches and clears registers/stack/frames;
  the pane shows `state: detached`.

### Breakpoints

- In the Listing view, click the **gutter** at the left of a row
  (hover: `toggle breakpoint`). A set breakpoint shows a red `●`.
- The `Breakpoints (static)` list in the Debugger pane shows each
  breakpoint as `0x<ADDR>` with an `x` button to remove it.
- Each breakpoint row also has a `cond` field: enter `reg==value` or
  `reg!=value` (register names from the Registers list, plus `pc`/`sp`/
  `fp`/`cpsr` and mapped AArch64 `x0`–`x15`/`x29` aliases; value `0x…`
  hex or decimal) and leave the field to apply it. Invalid syntax logs
  `[debug] bad breakpoint condition ...` and leaves the previous
  condition in place. Conditions are evaluated on each hit for Linux
  ptrace and the QEMU gdbstub backend; a false condition resumes
  without stopping. Windows and macOS native backends report
  conditional breakpoints unsupported. Conditions apply to a live
  session immediately and to the next launch/attach/connect, but are
  session-only (not saved in `.dcproj`).
- Toggling also updates the live debuggee when one is attached, and
  breakpoints are saved in projects (§13).

### Registers and stack

In the right dock's **Debugger** header (shown by default):

- `state: <status>` (e.g. `detached`, `launched (exec stop)`,
  `stopped rip=0x<ADDR>`, `exited <code>`, `connected <host:port>`).
- **Registers** — one editable text field per register (for the ptrace
  x86-64 backend: `rax rbx rcx rdx rsi rdi rbp rsp r8–r15 rip eflags`).
  Edit a field and leave it (focus loss) to write the value to the
  debuggee; the value is parsed as hex (`0x…`), decimal, or bare hex,
  and logged as `[debug] <name> = 0x<VAL>`. Before launch the pane
  shows `not launched`.
- **Stack (RSP)** — 16 qwords as `0x<ADDR>: 0x<VALUE>`. Clicking a stack
  row jumps to the **value** address (not the stack address), selecting
  the containing function if any.
- **Call stack** — when stopped, frames as
  `#<index> 0x<ADDR> <function or ->` (static addresses; the function
  name comes from the loaded database when known). Clicking a frame
  jumps to it. The walk uses the frame-pointer (`rbp`; macOS ARM64
  `fp`/`x29`) chain and, on x86-64 when the database has
  `.eh_frame`/`.debug_frame` CFA rules, the CFA rule per frame;
  cycles/repeated CFAs stop the walk and it is capped at 128 frames.
  The ptrace and gdbstub backends both fill the list; on gdbstub
  AArch64 only the frame-pointer chain applies. There is no live
  locals/variables view in the Debugger pane; the right dock's
  **Debug locals** panel shows the selected function's static
  DWARF/PDB locals.
- **Edit memory...** — enabled while a debugger is attached; opens a
  dialog with a static address (prefilled from the selected listing
  address, bias-adjusted before the call) and a hex-bytes field
  (`90 cc 0x00`, comma/space-separated or contiguous; validated on
  Write). It calls `Debugger::write_memory`; errors (bad address/hex,
  no debugger, or backend unsupported) stay in the dialog and log line.

### Memory access and watchpoints

Memory access has both GUI and library surfaces:

- `Debugger::read_memory` works on both backends. `write_memory` works
  only on the gdbstub backend (binary `X` packets), which the Debugger
  pane's **Edit memory...** dialog uses; on every native backend it
  returns `write_memory unsupported by native backend yet` (shown as
  a dialog error). The separate **Patch bytes...** menu/dialog edits
  bytes in the loaded database (static file view), not the running
  debuggee. (The macOS native implementation has a private
  `write_memory` used internally to patch/remove breakpoint bytes; it
  is not public API and the public wrapper remains unsupported.)
- Hardware watchpoints exist only on the Linux native implementation
  (DR0–DR3): the `Debugger` wrapper in `src/debuggers/debugger.rs` forwards
  `set_watchpoint`/`remove_watchpoint`/`watchpoints` (other native
  backends and the gdbstub wrapper report unsupported, though the
  gdbstub client itself implements `Z2`–`Z4`). An execution watchpoint
  stops before the instruction at the address runs, a data
  (`Read`/`Write`/`Access`) watchpoint stops after the accessing
  instruction; installed watchpoints are cleared on detach. The
  Debugger pane exposes them (`Watchpoints (<n>)`: address field
  prefilled from the selected listing address, Write/Read/Access/Exec
  and length selectors, `Set`, and a per-slot `x` to remove); no CLI
  surface sets one.

## 10. Connecting to QEMU (gdbstub)

**Debugger → Connect QEMU (gdbstub)...** or the toolbar `QEMU` button
(hover `Connect to QEMU gdbstub (host:port)`) opens the
`Connect QEMU (gdbstub)` dialog:

- `Host:port (QEMU -g / -s):` — default `127.0.0.1:1234`
- `Architecture (x86_64 or aarch64):` — default: the database's arch
- `Launch QEMU command (optional, run manually):` — **display only**:
  the text in this field is not executed; the example shown is
  `Example: qemu-system-x86_64 -gdb tcp::1234 -S -kernel ...`.
  Start QEMU yourself (e.g. with `-s -S`), then click `Connect`.

On connect, any existing session is detached, current breakpoints are
applied, and the state becomes `connected <host:port>`. Failures log
`[debug] gdb connect failed: <err>`. Headless equivalent:
`--debug-gdb HOST:PORT` (§17).

## 11. Plugins

**Plugins** menu:

- `Plugin list...` — dialog `Plugins` listing each plugin as a checkbox
  `<name> v<version> (<kind>)`; toggling enables/disables it (hooks and
  `run` then skip it) and recomputes the pseudocode. The dialog also has
  `Run banner plugin` and `Load native plugin...` buttons.
- `Load native plugin (.so)...` — file dialog filtering
  `Native plugin` (`so`, `dll`, `dylib`).
- `Run banner plugin` — runs the built-in `banner` plugin, appending its
  output to the Output pane.

Built-in plugins (`magic-comments`, `string-xrefs`, `banner`) are
registered at startup; enabled plugins can rewrite pseudocode lines via
their decompile hook on every (re)decompile, logging
`[Plugin] <name> rewrote <func>` / `skipped <func>` to Output.
Enable/disable individual plugins with their checkbox in
`Plugin list...`.

### Native plugins (.so/.dll/.dylib, C ABI)

The file is loaded with `dlopen`/`LoadLibrary` and must export
`decompilationcraft_plugin_entry`, returning a `DcPlugin` vtable
`{name, version, agree(path,arch)->int, run()->int,
decompile(func, buf, cap)->len/-1, term}` (fields may be NULL;
`decompile` receives the function's plain-text pseudocode and may
rewrite it in place, returning the new length or a negative value to
leave it). Sample source: `plugins/examples/sample_plugin.rs`
(compile with `rustc --crate-type cdylib`). This is the documented C
ABI, **not** IDA's C++ ABI.

### Wine DLL plugins (PE)

When the picked file's first bytes are an `MZ` stub whose `e_lfanew`
points at a `PE\0\0` signature, the GUI loads it **via the Wine shim**
instead (log: `[Plugin] loaded <name> via Wine shim`): real IDA plugin
DLLs run under `tools/wine-ida-shim/build/ida64.exe` — under Wine on
Linux/macOS (the `WINE` environment variable overrides the `wine`
binary), natively on Windows. The shim path can be set with the
`DECOMPILATIONCRAFT_IDA_SHIM` environment variable; if no shim is found
the load fails with
`IDA shim (ida64.exe) not found: build tools/wine-ida-shim or set DECOMPILATIONCRAFT_IDA_SHIM`.
The `plugin_t` lifecycle (`init`/`run`/`term`) works through the shim,
and Hex-Rays decompile callbacks are invoked on fabricated buffers
(verified variadic ABI: `hxe_print_func`=13, `hxe_func_printed`=14,
`hxe_text_ready`=109, `hxe_interr`=11; rewritten lines echo to the
host) — the full Hex-Rays decompile path is still partial (some hexdsp
codes unmodelled) — see [IDA_PLUGIN_COMPAT.md](IDA_PLUGIN_COMPAT.md). Build the shim with
`tools/wine-ida-shim/build.sh`.

Headless, `--plugin FILE` (in the dump/export modes) and `--load-plugin`
use the same dispatch: PE files go through Wine, everything else native.
(The README's older note that the GUI/CLI use only the native loader is
stale; `app.rs` and `main.rs` both sniff PE and dispatch.)

### Manifests (*.dcplugin)

`PluginHost::load_manifests(dir)` (library API in `src/plugins/mod.rs`)
discovers `*.dcplugin` files: `key=value` lines (`#` comments allowed)
with `name`, `version`, `kind`, `enabled`, and — for `kind=native` —
`entry=<library-file>` resolved relative to the manifest's directory;
`enabled=false` registers the plugin disabled. Example provided at
[../plugins/sample.dcplugin](../plugins/sample.dcplugin):

```text
name=sample-annotator
version=1.0
kind=native
entry=sample_plugin.so
enabled=true
```

> **Wiring note:** headless modes scan manifests with `--plugin-dir DIR`
> (repeatable, on the dump/export/load-plugin modes; `load_manifest_dir`
> runs before `--plugin`), `--list-plugins [DIR]` lists them, and the
> GUI auto-loads `$DC_PLUGIN_PATH`, `./plugins` and `<exe-dir>/plugins`
> at startup (`load_default_manifest_dirs`).

## 12. IDC scripts

- **File → Run IDC script...** — file dialog filtering
  `IDC script` (`idc`). The script runs against the currently open
  database; its captured output lines go to the Output pane, recorded
  renames/comments are applied to the database, the current function is
  recomputed, and the outcome is logged as `[IDC] <path> -> <value>` or
  `[!] IDC <path>: <err>`.
- Headless: `--idc SCRIPT.idc [--file DB]` (§17). Without `--file` it
  runs against the demo database. The code also accepts an undocumented
  `--save-project OUT.dcproj` to write the (renamed/commented) database
  back as a project.

The interpreter covers a substantial IDC subset (`src/scripting/idc.rs`,
host in `src/scripting/idc_host.rs`); only recorded renames and comments are applied.

## 13. Projects (.dcproj)

- **File → Save project (.dcproj)...** — dialog filtered to
  `DecompilationCraft project` (`dcproj`), default name `project.dcproj`.
- **File → Open project (.dcproj)...** — same filter; also any `.dcproj`
  file opened via **Open binary...**, drag-and-drop, or the command line.
- **File → Open demo database** — back to the demo (not a project).

A `.dcproj` is a line-based UTF-8 file (`DCPROJ 1`) storing the whole
database (title, path, arch/ISA/format, entry, PDB path, debug sections,
segments as hex, imports, strings, local types, functions with
instructions, pseudocode, library tags, debug locals) plus session
state: backend, function renames, variable renames, retypes, and
breakpoints. Unknown tags are ignored on load. On open, an empty saved
backend falls back to `hexrays`, register edits/selection/debug state
are reset, and function 0 is selected.

## 14. Export, PDF, and printing

From the **File** menu (duplicates in **Edit** noted):

- `Save pseudocode...` (File and Edit) and `Export decompiled...` (File)
  — **the same action**: save dialog (`C source`, `c`/`txt`), default
  `<function>.c`, writing the current function's displayed pseudocode
  (honouring renames/retypes/backend/plugin hooks).
- `Export all decompiled...` — save dialog, default `decompiled_all.c`;
  every function under a `/* <title> (<format>, <arch>) backend=<id> */`
  header, each function headed `/* === <name> @ 0x<ADDR> === */`.
- `Export C header/source bundle...` — pick a folder; writes
  `decompiled.h` (`#pragma once` + one prototype per function,
  `void <name>;` when no prototype is stored) and `decompiled.c`
  (all functions).
- `Print current view... (Ctrl+P)` — prints the current view (whichever
  of Pseudocode/Listing/Hex/SSA is showing) via the system print command
  (`lpr`, then `lp`, on Unix; Notepad `/p` on Windows).
- `Save as PDF...` — the current view as PDF, default `<function>.pdf`.
- `PDF: all functions...` — all functions as PDF, default
  `decompiled_all.pdf`, titled `<title> - all functions`.

**Edit** also offers `Copy pseudocode` and `Copy all decompiled`
(clipboard versions of the first two exports). Headless equivalents are
in §17 (`--export-decompiled`, `--export-pdf`, `--print-decompiled`
all cover *all functions*).

## 15. Themes

- **Options → Theme:** selectable `System`, `Dark`, `Light`. `System`
  (the default) follows the OS theme (detected via `gsettings` on
  Linux; re-read when the window regains focus).
- Toolbar button labelled `Theme: System (Dark)` / `Theme: System (Light)`
  / `Theme: Dark` / `Theme: Light` (hover
  `Cycle theme (System/Dark/Light)`) — each click cycles
  System → Dark → Light → System. Under `System` the label shows the
  currently resolved appearance in parentheses.

## 15a. Assembler override

The status bar and Output pane show the assembler detected by the format
loader (e.g. `GNU AS`, `LLVM / Clang 'as'`, `MASM`, `NASM`, `FASM`, `TASM`,
with `(inferred)` suffixes for compiler-correlated guesses). To adjust it:

- **Options → Assembler override...** opens a dialog prefilled with the
  current label and shows the auto-detected value for reference. Preset
  buttons insert the recognized labels above; the text field also accepts any
  custom printable-ASCII name (trimmed, at most 64 characters). **OK**
  applies and saves the override immediately; **Auto** clears it back to
  auto-detection; **Cancel** leaves it unchanged.
- **Options → Auto (clear override)** appears when an override is active and
  clears it in one click.
- The Options menu displays `Assembler (auto|override): <name>` so the
  auto-detected value stays visible whenever no override is set. Output logs
  `[*] Assembler override: <name>` or `[*] Assembler: auto-detected <name>`.
- The override is persisted in the settings file (`assembler_override\t<name>`;
  empty or absent means auto-detect) and applies to the demo database, opened
  binaries and `.dcproj` projects alike. `.dcproj` files themselves do not
  store an assembler label.

Precedence across GUI and CLI: **CLI `--assembler NAME` > persisted settings
override > loader auto-detection**. `--assembler auto` clears both overrides
so `--dump-config` shows the exact auto-detected label.

## 16. Keyboard shortcuts

Handled in `handle_keyboard` (`src/gui/app.rs`). **All of these are ignored
while a text field has focus.** `Ctrl` below is the platform command
modifier (Ctrl on Windows/Linux, Cmd on macOS). Dialogs confirm with
Enter (after the field loses focus) or their button.

| Keys | Action |
|---|---|
| `F5` | Decompile the current function again |
| `F2` | Toggle a breakpoint at the selected listing address |
| `Ctrl+B` | Toggle a bookmark at the cursor address (selected listing address, else current function) |
| `Tab` | Cycle Pseudocode → Listing → SSA → Pseudocode (Hex → Pseudocode) |
| `Ctrl+G` | Jump to address… dialog |
| `Ctrl+F` | Find in pseudocode… dialog |
| `Ctrl+Shift+F` | Find bytes… dialog (hex pattern or ASCII text, `??` wildcard) |
| `Ctrl+C` | Copy the current pseudocode lines to the clipboard (only when an identifier is selected or lines are displayed) |
| `Ctrl+P` | Print the current view |
| `N` (no modifiers) | Rename the selected identifier |
| `Y` (no modifiers) | Retype the selected identifier (§6) |
| `↑` / `↓` | Move one line/instruction (clamped, no wrap): in Pseudocode moves the pseudocode line and syncs the listing address; in Listing moves the instruction and syncs the pseudocode line; no-op in SSA and Hex |
| `Esc` | Clear the selected identifier |
| `Enter` (in dialogs) | Confirm Jump / Find / Find bytes / Patch bytes / Rename / Retype |

See [KEYBOARD.md](KEYBOARD.md) for the same table in short form.

## 17. Command-line modes

`decompilation-craft --help` (or `-h`, anywhere in the arguments) prints
the usage text and exits. Headless modes need no window. Exit codes:
`2` for a missing/invalid argument, `3` for load/run errors (with one
exception: `--list-functions` and `--disasm` also report load failures
as `2`, with the usage text). Full flag semantics are in
[CLI_REFERENCE.md](CLI_REFERENCE.md).

Headless loads also accept `--assembler NAME` (repeatable, last wins; `auto`
clears) to adjust the assembler label in `--dump-config` and all dump/export
modes. Recognized presets include `"GNU AS"`, `"LLVM / Clang 'as'"`, `"MASM"`,
`"NASM"`, `"FASM"`, `"TASM"`; any custom printable-ASCII name (≤ 64 bytes) is
allowed. Precedence: `--assembler` > persisted settings override > loader
detection (§15a).

| Mode | Syntax | Effect |
|---|---|---|
| GUI | `decompilation-craft [FILE]` | Open the GUI; demo database when no `FILE` (first non-flag argument) |
| Dump | `--dump-pseudocode FILE [--backend ID] [--att] [--ssa] [--ir] [--libmatch F] [--pdb F] [--plugin F]` | Print `; <title> (<format>, <arch>) backend=<id>`, then per function `=== <name> @ <ADDR> ===`, pseudocode (or SSA with `--ssa`, which wins over `--ir`; or the pre-SSA IR with `--ir` — `ir <name> @ <addr>` plus block/statement lines), a `; listing` section, and with `--att`/`--syntax att` an extra `; disassembly (AT&T)` section |
| Dump config | `--dump-config FILE` | One line of JSON: arch/format/isa, compiler/assembler/calling convention, `backend_default`, functions (name/addr/end/prototype/instruction+line counts), segments, import names, local types (name/size/fields with type/name/offset); `"assembler"` honours `--assembler NAME` / settings override (§15a) |
| List functions | `--list-functions FILE [--file FILE]` | One `0x<addr>⇥<name>⇥<size>` line per function, sorted by address (`--file` is the fallback when no positional follows the flag) |
| Disasm | `--disasm FILE [--addr SPEC] [--count N] [--file FILE]` | One function's listing as `0x<addr>⇥<bytes>⇥<instruction>⇥<kind>` lines; `--addr` takes an address (hex/decimal) in a function or a function name (default: the entry function); `--count` caps the lines |
| Export | `--export-decompiled FILE [--out OUT.c] [--export-dir DIR] [--export-json OUT.json] [--backend ID] [--libmatch F] [--pdb F] [--plugin F]` | Indented decompiled C for all functions: to stdout when no `--out`/`--export-dir`/`--export-json`; `--out` one file; `--export-dir` one `<name>_<ADDR>.c` per function plus `all.c`; bare `--export-json` writes `decompiled.json` |
| PDF | `--export-pdf FILE [--out OUT.pdf] [--backend ID] [--libmatch F] [--pdb F] [--plugin F]` | All functions as PDF (default `decompiled.pdf`) |
| Print | `--print-decompiled FILE [--backend ID] [--libmatch F] [--pdb F] [--plugin F]` | All functions via the system print command |
| Plugin | `--load-plugin FILE [--file DB] [--plugin-dir DIR]...` | Load a plugin (PE → Wine shim, else native) against `DB` or the demo database; prints loaded/init lines, `agree()` results, each plugin's `run()` output, and the first function after plugin hooks |
| List plugins | `--list-plugins [DIR]` | List `*.dcplugin` manifests in `DIR` (default `.`) as name/version/entry/manifest lines |
| MCP server | `--mcp` | MCP stdio server: JSON-RPC 2.0, one message per line on stdin/stdout, logs to stderr, clean exit on EOF (see [MCP.md](MCP.md)) |
| IDC | `--idc SCRIPT.idc [--file DB] [--save-project OUT]` | Run an IDC script against `DB` or the demo database; prints output and recorded `[IDC] rename/comment` lines, then the result value (`--save-project` is implemented but not in `--help`) |
| Debug (ptrace) | `--debug-run FILE [--breakpoint main\|entry\|0xADDR]...` | Linux ptrace session on a real executable (never `-`); with no `--breakpoint`, defaults to `main`, else the entry point; prints stops, registers, stack, `[frames]`/`[frame]` call stack (names when the file loads), exit |
| Debug (gdbstub) | `--debug-gdb HOST:PORT [--arch x86_64\|aarch64] [--breakpoint 0xADDR]... [--file DB]` | QEMU gdbstub session; `--file` (implemented, not in `--help`) enables symbol breakpoints; prints registers, stack, `[frames]`/`[frame]` addresses (no symbol DB passed to the headless GDB session) |

Common options:

- `--backend ID` — `hexrays` (default), `ghidra`, `cpp`, `java`, `kotlin`,
  `scala`, `csharp`, `vb6`, `rust`, `swift`, `objc`, `dart`, `go`, `pascal`,
  `ada`, `basic`, `javascript`, `fortran`, `cobol` (`delphi` = `pascal`).
  When the input is a `.dcproj` and no `--backend` is given, the
  project's saved backend is used.
- `--isa ID` / `--format ID` — force the ISA / format registry id on
  headless loads only (the GUI and `.dcproj` projects ignore them; a
  project records an `[override] … ignored for project files` message).
  `--format` tries that loader directly, skipping detection/UPX unwrap;
  `--isa` re-sweeps every function with that decoder before
  annotation/discovery/decompilation. Missing or unknown ids are usage
  errors (exit `2`, known ids listed) and are validated before any mode
  runs. See [CLI_REFERENCE.md](CLI_REFERENCE.md).
- `--libmatch FILE` — apply a text `.siglist` signature file.
- `--pdb FILE` — apply an external PDB (PE files also auto-resolve the
  CodeView PDB beside the executable).
- `--plugin FILE` — load a native plugin (PE → Wine, else native) and
  run its decompile hooks before exporting.
- `--plugin-dir DIR` (repeatable) — load `*.dcplugin` manifests from
  `DIR` before `--plugin` in the dump/export/load-plugin modes (the GUI
  auto-loads default plugin directories instead; with no headless mode
  it exits 2).
- `--header FILE` (repeatable) — load a header/source file after the
  binary in headless loads (`.h`/`.hh`/`.hpp`/`.hxx`/`.c`/`.cpp`/`.cc`/
  `.cxx`, `.cs`, `.pas`/`.pp`/`.inc`, `.ads`/`.ada`, `.go`, `.rs`):
  parse failures warn and the dump continues, unknown extensions exit 2
  (GUI: **File → Load Header File...**).
- `FILE` may be `-` to read stdin in the dump/export modes (a
  `DCPROJ` payload on stdin is recognised); `--debug-run` needs a real
  executable path.

## 18. Known label quirks (summary)

These are places where a label or the README is ahead of the code —
documented here so they are not mistaken for features:

1. Pseudocode call hover says `(double-click: go)` — double-click in
   Pseudocode renames; double-click operands in Listing to jump (§3).
2. Toolbar `AT&T`/`Intel` selector is always visible, but AT&T
   conversion (and the View-menu checkbox) is x86-only (§8).
3. `--plugin-dir` and `--header` need a headless mode (both exit 2 in
   GUI fall-through; the GUI auto-loads plugin dirs and has its own
   header entry) (§17).
4. Wine-shim Hex-Rays callbacks run on fabricated buffers; the full
   decompile path is still partial (§11).
5. Arrow keys move lines/instructions in Pseudocode and Listing
   views, but are a no-op in SSA and Hex (§16) — shorter summaries
   that say simply "navigate lines" gloss over that.
6. `--idc --save-project` and `--debug-gdb --file` work but are absent
   from `--help` (§17). The `--help` Formats/ISAs lists are likewise
   shorter than the actual loader/ISA registries (§1).
7. There is no assembler/instruction encoder in this tree, so
   **Edit → Patch bytes...** only patches raw hex bytes; there is no
   `Assemble` action and the detected assembler label is informational
   (§6a). Patches have no undo/redo and only re-decode overlapping
   instructions in functions (§6a).
