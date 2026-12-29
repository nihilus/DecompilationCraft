# DecompilationCraft

<img src="docs/icon.png" alt="DecompilationCraft icon" width="120" align="right" />

An IDA Pro- and Ghidra-style disassembler and pseudocode decompiler GUI written in Rust. It is a look-alike built around those tools' layout and concepts, not Hex-Rays, IDA Pro or Ghidra themselves.

![DecompilationCraft GUI](docs/screenshot.png)

The GUI is built with [egui](https://github.com/emilk/egui) / [eframe](https://github.com/emilk/egui/tree/master/crates/eframe) (native desktop on Linux, macOS and Windows) and [rfd](https://github.com/RustFileDialog/rfd) for native file dialogs. The format loaders, disassemblers, pattern lifter, symbol readers, LibMatch-style matcher, plugin host and debugger live in the library crate, where most of them are tested without a display. Dependencies are `eframe` 0.37, `rfd` 0.14 and `libc` only; the crate is Rust edition 2024 and is built only with `cargo-1.97`.

## Features

### Formats and loading

Loaders sit behind a `BinaryFormat` trait and a registry (`src/formats/`: 35 loaders in `loaders()`, plus extension-dispatched COM — 36 ids in `format_ids()`):

- **ELF:** 32- and 64-bit, both byte orders, `PT_LOAD` segments, sections, symtab/dynsym, PLT relocations, `.debug_*` sections kept for the symbol readers; PowerPC64 ELFv1 (big-endian) resolves `.opd` function descriptors to the real code address, while ELFv2 is little-endian (`ppc64le`)
- **PE:** sections, exports, imports via the IAT, CodeView RSDS PDB path
- **Mach-O:** 64-bit segments/symtab, dyld bind info and export trie, 64-bit Objective-C `__objc_classlist` metadata, and 64-bit Swift 5 metadata (`__swift5_types`/`__swift5_types2` type descriptors, `__swift5_protos` protocol descriptors, field names/types via type-descriptor field pointers; names/types go to `local_types`/`data_symbols`; reflection offsets and protocol conformances are not decoded)
- **COFF:** object and executable files, symbol table
- **OMF:** 16/32-bit Intel Relocatable Object Module Format records (THEADR/LHEADR, LNAMES, SEGDEF 0x98/0x99, GRPDEF, LEDATA/LIDATA 0xA0–0xA3, MODEND entry); segments are laid out from synthetic `0x400000`, fixups and symbol records are not applied
- **PEF:** classic Mac OS `Joy!peff` containers (PowerPC/CFM-68K): section headers/name table and section bytes as segments, loader imports, main entry and export key/symbol tables; pattern data stays packed and relocations are not applied
- **SOM:** HP-UX SOM (PA-RISC) header, auxiliary headers (incl. exec aux), space/subspace dictionaries mapped to segments and symbol dictionary; fixups, relocations and dynamic loader tables are not parsed
- **ECOFF:** MIPS/Alpha magic, file and section headers, entry point from the a.out header
- **a.out:** classic 32-byte exec header, nmagic, nlist symbols
- **Archive:** Unix `ar` archives (`.a`); members are loaded through the registry and merged (nested archives included, thin archives not recognised)
- **Raw binary:** fallback loader, loaded at `0x400000`
- **Turbo Pascal EXE / TPU:** 16-bit DOS `.EXE` linked by TPC/BPC (MZ header, relocation-derived code/data split, entry CS:IP, SS:SP stack; `tp_exe`) and compiled `.TPU` units (`TPU6`/`TPU9`/`TPUQ` headers, unit name and interface symbol names from the hash-table dictionary; `tpu`)
- **NE:** 16-bit New Executable (MZ stub + NE header; target OS OS/2 vs Windows at +0x36, module flags/type, expected Windows version, segment table bounds/alignment, entry/stack CS:IP mapped through segments, resident/non-resident name tables, module references/imported names, entry ordinals, per-segment relocation summary with safe internal 16-bit offset fixups applied, Windows and OS/2 resource tables summarised; selector/far-pointer/movable-target relocations and resource payloads are not resolved)
- **LX/LE:** OS/2 Linear Executable (object table)
- **MS-DOS .COM:** loaded at `0x100` (selected by extension)
- **UPX:** packed images are detected and unpacked natively in pure Rust (`src/unpackers/upx.rs`: NRV2B/NRV2D/NRV2E in LE32/8-bit/LE16 widths via `decompress_block`, plus LZMA method 14 via `decompress_upx_lzma`/`src/unpackers/lzma.rs`; modern PackHeader, LE ELF and PE32/PE32+ layouts), falling back to a system `upx -d` when native unpacking fails
- **TE:** UEFI Terse Executable (40-byte TE header over a PE32/PE32+ section table; base-relocation/debug directories in the header are not walked)
- **XCOFF:** AIX XCOFF32/64 (both big-endian PowerPC; `xcoff32`/`xcoff64` loaders, symbol/string tables, csect-derived functions)
- **VxD:** MZ stub + `LE` header Windows virtual device drivers (checked before the generic LX/LE loader)
- **b.out:** GNU BFD `b.out` (Intel i960) object/executable; text is exposed as a raw segment with symbols (no i960 decoder)
- **LLVM bitcode:** `.bc` plain/wrapped bitstream container walk (block/abbrev/record structure; no LLVM IR decode)
- **WebAssembly:** `.wasm` section stream (types/imports/functions/memory/exports/start/code/data, `name` section); function addresses are code-body file offsets
- **Intel HEX / Motorola S-record:** `.hex`/`.ihex` and `.srec`/`.s19`/`.s28`/`.s37` ASCII records mapped at their absolute addresses (checksums validated)
- **Tektronix HEX:** Extended Tektronix HEX (`.tekhex`/`.thx`, `%<LL><type><CC><payload>` records) mapped at their absolute addresses
- **Amiga:** AmigaDOS `HUNK_HEADER` load-module executables (code/data/bss hunks; `HUNK_UNIT`/`HUNK_LIB` rejected)
- **Game Boy:** `.gb`/`.gbc` cartridge ROMs (Nintendo-logo and header-checksum checked; banks 0/1 mapped, later MBC banks not mapped as segments)
- **iNES:** NES ROMs (`NES\x1A` header, PRG/CHR sizes, mapper-agnostic fixed $8000 window; no mapper emulated)
- **IDA databases:** `.idb`/`.i64` files (IDA0/1/2 magic, incl. ZIP-packed containers holding `.id0`/`.id1`/`.nam`/`.til`) import as a raw database with extracted strings; full B-tree restore is not implemented
- **Ghidra databases:** `.gzf` files import the same way (strings + raw bytes)
- **Java:** `.class` (constant pool, methods, `Code`) and `.jar` (stored entries; deflated entries are reported, not inflated), plus `.java` sources by path
- **APK:** Android packages (ZIP with a root `AndroidManifest.xml` or `classes*.dex` entry); DEX entries are loaded through the DEX loader at 64 MiB strides and the manifest is summarised (binary AXML chunks other than string pool and manifest attributes are skipped)
- **Dalvik DEX:** `.dex` (versions 035/037/038/039/040/041; header checksum, string/type/proto/field/method/class_def tables, ULEB128 class data and `code_item` instruction arrays disassembled with the Dalvik ISA; base 0, VA = file offset; optimized `dey` ODEX noted but not parsed)
- **VB6:** PE files with VB indicators are scanned for p-code procedures (best-effort VB5 header walk with a bounded p-code sweep fallback); `.bas`/`.frm`/`.cls`/`.vbp` sources load by path
- **.NET:** PE files with a CLR directory parse ECMA-335 metadata (#Strings/#US/#Blob/#~) and disassemble CIL method bodies

### Disassembly

Disassemblers sit behind an `Isa` trait (`src/isa/`), each a subset decoder rather than a complete ISA implementation:

- **Subset decoders:** x86-64/i386 (i386 rides the x86-64 decoder; VEX/AVX/AVX2, FMA3, BMI1/BMI2, AES-NI/PCLMUL and SSE4.1/4.2 subsets plus a small EVEX subset), Intel 8086 (i8086), AArch64 (branches, add/sub immediate and shifted, mov wide, ldr/str immediate, ldr literal, stp/ldp, adr/adrp, svc/brk, PAC/MTE/SVE2 subsets, an Advanced SIMD/NEON subset with vector load/store, ld1/st1 structures, movi/dup/moves, integer/FP arithmetic, shifts, permutes and AES/SHA crypto, with fallback `.inst` words outside the subsets), ARM AArch32 (arm32; NEON load/store multiple structures, three-register integer/FP arithmetic, logical/compare, widening, permute/narrowing, shift-immediate and movi/mvni subsets), RISC-V 32/64 (base integer, M, A, F/D scalar FP, compressed RVC and Zbb/Zbs/Zba subsets plus RVV), LoongArch 32/64, Andes NDS32, nanoMIPS, MIPS, MIPS16e (mips16), microMIPS32 (micromips), MIPS MDMX (MadMax), MIPS32 DSP ASE, DEC Alpha (alpha), DEC VAX (vax), PowerPC 32/64, SuperH (SuperH4), AVR8, MC68000 and PDP-11, JVM bytecode, CIL (ECMA-335) and VB6 p-code, plus LoongArch/NDS32/nanoMIPS/s390x, PA-RISC (hppa), SPARC/SPARC64, IA-64, Cell SPU, MOS 6502, Motorola 6800, Intel 8048/8051/8085, BPF/eBPF, CP-1600, CR16, Axis CRIS, Dalvik, Mitsubishi D10V/D30V, Fujitsu FR30/FR-V, Renesas H8/300/M32C/RL78/RX, HCS08/HCS12, M8C, M32R, MMIX, Panasonic MN10200/MN10300, Moxie, MCS-96, PIC16, TI MSP430, TI PRU, Toy, Z80, MicroBlaze, S+CORE, XSTORMY16, DLX, Intel i860, LM32, Motorola M*Core, Nios II, picoJava (PJ), TILE-Gx, WDC 65C816, XC16X, Zilog Z8K, IQ2000, MT, WebAssembly (wasm), OpenRISC 1000 (or1k), MIPS-X (mipsx), Sharp SM83 (Game Boy), Ubicom IP2000 (ip2k), Toshiba MeP (mep), TI TMS320C54x (tic54x), ARC, Xtensa, Hexagon, Renesas M16C/V850, Infineon TriCore and DATA (raw bytes), each in its own `src/isa/*.rs` module (the or1k/mipsx/ip2k/mep/tic54x and former-stub decoders are transcribed/cross-checked against binutils tables — see their file headers)
- **Registry coverage:** 105 ids in `isa::names()` — the 11 alf target families (x86-64, i386, AArch64, AArch32, RISC-V 32/64, LoongArch 32/64, NDS32, nanoMIPS, MIPS, PowerPC 32/64, s390x) with their endianness variants (e.g. `aarch64be`, `nds32be`, `nanomipsbe`, `ppc64le`), plus Alpha, PA-RISC (HPPA), PDP-11, SuperH4, AVR8 and MC68000, and the rest of Ghidra's processor list (6502, 6800, 8048, 8051, 8085, BPF/eBPF, CP1600, CR16, Dalvik, HCS08, HCS12, M8C, MCS-96, PIC, SPARC, TI MSP430, Toy, Z80, IA-64, DATA, IP2000, MeP, OpenRISC 1000, SM83, TMS320C54x, MIPS-X, and the additional decoders listed above)
- **No stub ISAs:** `grep -c '(stub)' src/isa/mod.rs` is 0 — every registered ISA (all 105 ids in `isa::names()`) has a real subset decoder in `src/isa/*.rs`; the former `arc`/`xtensa`/`hexagon`/`m16c`/`v850`/`tricore` stubs now decode (ARCv2EM, Xtensa, Hexagon packets, M16C, V850, TriCore). Out-of-subset encodings in a decoder may still fall back to `.inst` words

### Decompilation backends

Backends sit behind a `DecompilerBackend` trait (`src/decompiler/`):

- **Hex-Rays style** (`pattern.rs`): pattern lifter producing Hex-Rays-style C — `__int64 __fastcall`, `vN` locals with `[rbp-Xh]` comments, `LABEL_n` gotos, structured `if` for forward jumps
- **Ghidra style:** `undefined8`, `param_1`, `iVar1`, `FUN_401100`, `LAB_n`, `/* */` comments
- **C++ style:** `this`/`__thiscall` for methods, demangled names
- **Java style:** Java types and names, no goto
- **Kotlin (JVM) style:** `fun name(p: Int): Int {`, `val`/`var`, `when`, provable counted `for` ranges, `println`, `//` comments (id `kotlin`, `src/decompiler/frontends/kotlin.rs`; output flavour over the shared IR, no Kotlin metadata parsed)
- **Scala (JVM) style:** `def name(p: Int): Int = {`, `val`/`var`, `match`/`case`, explicit `return`, `//` comments (id `scala`, `src/decompiler/frontends/scala.rs`; output flavour over the shared IR, no Scala Signature/TASTy parsed)
- **C#/.NET style:** ILSpy flavour
- **VB6 style:** p-code flavour — `Dim`, `If Then`, `End Function` (real VB5/VB6 p-code bodies — database isa `vb_pcode`/`vb6`/`vb5` — decompile via the stack-simulating `bytecode::pcode` frontend over the `vb_pcode` sweep; native bodies use the `frontends::vb6` flavour)
- **Rust style:** `fn name(arg1: i64) -> u64` flavour — Rust types, demangled names
- **Swift style:** `func name(param1: Int) -> Int`, `let`/`var` locals, Swift types, `guard` for provable early returns (id `swift`, `src/decompiler/frontends/swift.rs`; output flavour over the shared IR, not Swift SIL/AST recovery; Mach-O Swift metadata names/types are loaded into `local_types`/`data_symbols`, and a minimal `$s`/`_$s` path demangler handles plain module/type/function names)
- **Objective-C style:** `-[Class selector:]` / `+[Class selector]` headers, `[receiver selector:arg]` message sends, `@interface`/`@protocol` comments from exact Mach-O metadata names (id `objc`, `src/decompiler/frontends/objc.rs`; output flavour over the shared IR, no runtime type or property reconstruction)
- **Dart style:** `int name(String a1, int a2) {`, `final`/`var` locals, `//` comments (id `dart`, `src/decompiler/frontends/dart.rs`; Dart-flavoured pseudocode over the shared IR, not Dart Kernel/AST or snapshot bytecode reconstruction)
- **Go style:** `func name(arg1 int64) int64` flavour — Go types, demangled names
- **Pascal/Delphi style:** `function Name(a1: Integer): Integer;`, `var` block, `begin`/`end;`, `Result :=` (id `pascal`, alias `delphi`)
- **Ada (GNAT) style:** `procedure Put (S : String) is`, `begin`, `end Put;`
- **BASIC style:** PIC-flavoured BASIC — `Function name(a1 As Byte) As Long`, `Dim`, `If ... Then`, `End Function` (id `basic`, `src/decompiler/frontends/basic.rs`)
- **JavaScript (WASM) style:** `function name(a0, a1) {`, `let` locals, `Math.*` builtins, `load_i32`/`store_i32` memory helpers — real wasm bodies decompile through the stack-simulating `bytecode::webasm` engine and are restyled by `frontends::javascript`; other databases take the shared `canonical_lines` flavour (id `javascript`, `src/decompiler/frontends/javascript.rs`)
- **Fortran 90/95 style:** `<type> function name(a1)`, `subroutine name(a1)`, `integer :: v1`, `if (c) then`, `do while (c)`, `call sub(args)`, `!` comments (id `fortran`, `src/decompiler/frontends/fortran.rs`)
- **COBOL style:** `IDENTIFICATION DIVISION.`/`PROGRAM-ID.`, `01` WORKING-STORAGE `PIC` items, `IF ... THEN`/`END-IF.`, `PERFORM UNTIL`/`PERFORM VARYING`, `MOVE`/`COMPUTE`, `CALL 'name' USING ...`, `* ...` comments (id `cobol`, `src/decompiler/frontends/cobol.rs`)

Chosen with `--backend hexrays|ghidra|cpp|java|kotlin|scala|csharp|vb6|rust|swift|objc|dart|go|pascal|ada|basic|javascript|fortran|cobol` (`delphi` is accepted as an alias for `pascal`).

All backends share one IR (`src/decompiler/ir.rs`, re-exported as `crate::ir`: values, blocks, branches, calls) and one SSA form (`src/decompiler/ssa.rs`) lifted from that IR, for every ISA; each language backend has its own frontend file under `src/decompiler/frontends/` (ada, basic, cobol, cpp, csharp, dart, fortran, go, java, javascript, kotlin, objc, pascal, rust, scala, swift, vb6; the Hex-Rays/Ghidra styles live in `src/decompiler/mod.rs` as `canonical_lines`/`ghidra_style`). x86-64/i386 keep the stack/arg-aware pattern lifter; other ISAs go through the generic IR lifter (VB p-code bodies are the exception: `VbBackend` routes them to `bytecode::pcode`, above). The SSA view and `--ssa` dump show the SSA form.

Honest note: `src/decompiler/microcode.rs` is a Hex-Rays-style typed microcode engine over our own IR, not Hex-Rays microcode (no ctree or microcode→C path), and there is no MFC/STL type recovery; Java/.NET inputs have real (best-effort) bytecode loaders feeding the same IR and VB p-code bodies decompile through `bytecode::pcode`, while the Java/Kotlin/Scala/C#/native-VB/Rust/Swift/Objective-C/Dart/Go/Pascal/Ada/BASIC/Fortran/COBOL *output* backends are flavours over it (no Swift SIL/AST, Dart Kernel/AST or snapshot bytecode, Objective-C runtime type reconstruction, Delphi, GNAT, BASIC, Fortran or COBOL object format is parsed). Swift Mach-O metadata decoding is limited to 64-bit type/protocol descriptors and field descriptors (no field byte offsets, metadata sizes, protocol conformances or generics), and Swift demangling is only a minimal `$s`/`_$s` identifier-path subset (no generics, substitutions, labels/types or old `_T` manglings).

### Symbols: DWARF, PDB and demangling

`src/symbols/`:

- **DWARF** (`dwarf.rs`): DWARF v2–v5 DIE walk over `.debug_info`/`.debug_abbrev` with strp/strx/addrx forms — subprogram names and address ranges, locals (simple `DW_AT_location` block/exprloc expressions are also decoded per local into `DwarfFunction::local_locations`: `DW_OP_fbreg`/`reg`/`breg`/`addr` with optional following `DW_OP_plus_uconst` steps; location lists are not evaluated), and the `.debug_line` program rendered as `file:line` listing comments
- **PDB** (`pdb.rs`): MSF 7.00 container, stream directory, DBI ModInfo module names, GSI `S_PUB32` publics, C13 line info, and TPI type reconstruction (aggregate/union/enum/alias/array layouts with sizes, fields, offsets, bitfield widths, enum values, and derived pointer/array/modifier type names)
- **Demangling** (`demangle/`): Itanium, MSVC, Rust v0, Go and Ada subsets, plus a minimal Swift `$s`/`_$s` identifier-path subset (`swift.rs`; plain module/type/function names; no generics, substitutions, labels/types or old `_T` manglings). A shared `looks_mangled()` prefilter routes all schemes through `demangle()`; load-time `formats::finalize` demangles function and import names for display (data symbols stay raw for `_ZTV`/`_ZTI`/`_ZTS` RTTI matching)
- **STABS** (`stabs.rs`): minimal `.stab`/`.stabstr` parsing with function symbols
- **Inlined functions:** DWARF `DW_TAG_inlined_subroutine` entries are marked inside their outer function (and synthesised when they have a real range)

`--pdb FILE` applies an external PDB; for PE files the CodeView PDB path is resolved automatically beside the executable.

### RTTI, SEH/unwind, IDC, print and PDF

- **RTTI recovery:** Itanium (`src/disassembly/rtti/mod.rs`: `_ZTI`/`_ZTV`/`_ZTS` typeinfo) and MSVC (`src/disassembly/rtti/msvc.rs`: TypeDescriptors and CompleteObjectLocators) are applied on load in `formats::finalize`, adding recovered types and `[RTTI]` log lines; Delphi VMT recovery (`src/disassembly/rtti/delphi.rs`) is included as available
- **SEH/unwind recovery:** PE `.pdata` (`RUNTIME_FUNCTION`/`UNWIND_INFO`) and DWARF `.eh_frame`/`.eh_frame_hdr` ranges are recovered on load (`src/disassembly/seh.rs`)
- **IDC scripts:** an interpreter for a substantial IDC subset (`src/scripting/idc.rs`, with the `Database` host in `src/scripting/idc_host.rs`; re-exported as `crate::idc`/`crate::idc_host`) runs headless via `--idc SCRIPT.idc [--file DB]`; recorded renames/comments are applied to the database
- **Print:** print the current view with `Ctrl+P` (or the File menu), headless with `--print-decompiled FILE`; printing goes through the system print command (`lpr`/`lp` on Unix, Notepad `/p` on Windows) via `src/print.rs`
- **Save PDF:** save the decompiled view (or all functions) as PDF from the GUI, or headless with `--export-pdf FILE [--out OUT.pdf]`; PDFs are written by the minimal dependency-free PDF 1.4 writer in `src/pdf.rs`

### LibMatch-style signatures

`src/signatures/libmatch.rs` matches a documented text format (`.siglist`, see `signatures/flirt.siglist`; FLIRT-compatible format): `pattern=` is hex with `??` wildcards and `?F`/`4?` nibble wildcards, plus `name=` and `module=` lines, and optional `proto=` (alias `decl=`)/`header=`/`lang=`/`conv=` fields. Matching is anchored at the function start: a match sets `Function::library` and, for `sub_*` functions without an authoritative debug/header prototype, applies the prototype and language/convention metadata (header in the match log line); real symbols are never renamed (a `sub_*` signature whose name is already used by another function is skipped, and already-named functions prefer an exact-name match). Built-in signatures are the 20 patterns over 9 names in `signatures/flirt.siglist` (incl. the glibc `_start` prologue and PLT0 resolver) plus 15 `BUILTIN_PROTOTYPES` (`strlen`, `memcpy`, `malloc`, ...). `src/signatures/prototypes.rs` runs in `formats::finalize` and adds the built-in prototype catalogue plus call-site prototype recovery (x86 SysV64/Ms64/i386 conventions and ABI-table rules for ARM/AArch64/MIPS/PPC/RISC-V integer arguments). Selected with `--libmatch FILE`. A SigClient lookup client (`signatures/sigclient.rs`) talking to SigServer (`signatures/sigserver.rs`) is also included: framed lookups over TCP or verified TLS, shared team and personal DBs, token auth, and CLI/env configuration — see [docs/SIGSERVER.md](docs/SIGSERVER.md).

### Plugins

`src/plugins/` is an IDA/Hex-Rays-compatible plugin host:

- Traits mirror the IDA `plugin_t` lifecycle (`init`/`run`/`term`, `wanted_name`, flags) and the Hex-Rays `plugin_t` (`agree(decompilation)` plus decompile hooks that can replace pseudocode lines)
- Built-in plugins, and manifest discovery from `*.dcplugin` files (`key=value` lines: `name`, `version`, `kind`, `enabled`)
- Native loading of `.so`/`.dll` plugins over a small C ABI: the plugin exports `decompilationcraft_plugin_entry`, returning a `DcPlugin` vtable `{name, version, agree(path,arch)->int, run()->int, decompile(func_name, out buffer)->len/-1, term}`. Sample source at `plugins/examples/sample_plugin.rs`, compilable with `rustc --crate-type cdylib`. Loaded with `--load-plugin FILE.so`

- **Wine shim** (`tools/wine-ida-shim`): mirrors HexCraft's X-Tension Wine bridge; the shim binary is named `ida64.exe` and exports the public IDA API surface (**1787 symbols** in `tools/wine-ida-shim/ida64.def` — `grep -c .` gives 1789 lines minus the `LIBRARY`/`EXPORTS` header lines): core APIs implemented/forwarded where feasible — logging, inf/dbinfo, names/functions/segments, xrefs, host-forwarded `get_bytes`/`ask_yn`/`ask_str`/`get_cmt` — and the remaining exports are generated bodies forwarding generically to the host (`api generic <name> ...` via `shim_generic`/`shim_generic_buf`), with documented per-kind defaults when the host has no generic verb, so plugin imports bind; there are zero `STUB_` macros in `shim.c` (`grep -c STUB_` = 0). It hosts real IDA plugin DLLs under Wine on Linux/macOS and natively on Windows; the `plugin_t` lifecycle (`init`/`run`/`term`), metadata and seeded name table work. Hex-Rays decompile callbacks use the verified variadic ABI (`hxe_print_func`=13, `hxe_func_printed`=14, `hxe_text_ready`=109, `hxe_interr`=11; see [docs/IDA_PLUGIN_COMPAT.md](docs/IDA_PLUGIN_COMPAT.md)). Build with `tools/wine-ida-shim/build.sh` (MinGW-w64). The library entry point is `PluginHost::load_wine`; the GUI Plugins menu and `--load-plugin` dispatch PE DLLs to the Wine loader and everything else to the native C-ABI loader (`load_plugin_dispatch`/`plugin_is_pe`)

Honest note: outside the Wine shim, native plugins use the documented C ABI above, not IDA's C++ ABI; the shim itself is v1 — see Limitations.

### Debugger

`src/debuggers/debugger.rs` dispatches to a native backend selected by target OS — Linux ptrace (`src/debuggers/debugger_linux.rs`, x86-64 ELF: spawn via `PTRACE_TRACEME`+exec or attach by pid (`Debugger::attach`, on the Linux/Windows/macOS native backends in `debugger.rs`), multi-threaded (`threads()`/`current_tid()`/`select_thread()`, new tids auto-traced via `waitpid(-1, __WALL)`), int3 software breakpoints, DR0–DR3 hardware watchpoints (`set_watchpoint`/`remove_watchpoint`/`watchpoints`), continue, step into/over/out, `GETREGS`/`SETREGS` register view and edit, stack qwords, memory reads), Windows Win32 Debug API (`src/debuggers/debugger_win.rs`, x86-64 PE; tracked threads via `threads()`/`current_tid()` with the stopped thread auto-selected, `OutputDebugString` text collected and drained via `take_logs()`), macOS Mach (`src/debuggers/debugger_macos.rs`, best effort and unverified on a Mac — see its file header; main thread only), and a stub elsewhere (`src/debuggers/debugger_stub.rs`). `--debug-run FILE` runs a headless native session. A portable QEMU gdbstub backend (`src/debuggers/debugger_gdb.rs`, GDB remote protocol over TCP: `g`/`G`/`m`/`c`/`s`/`Z0`–`Z4`/`z0`–`z4`/`D`) connects to `qemu -s -S` targets, with `--debug-gdb HOST:PORT` headless mode and a GUI connect dialog; in `debugger.rs` its step-over/step-out place a temporary breakpoint at the resume/return address (caller hint via `note_call_return` or a local decode at pc for step-over, the current frame's return address for step-out) and continue there, falling back to a plain single-step when no such address can be determined. See Command line.

### GUI

`src/gui/app.rs` follows the IDA/Ghidra layout: menu and toolbar; Pseudocode-A, IDA View-A (listing) and Hex View tabs; Functions, Imports, Strings and Xrefs dock; Data Type Manager and debug-locals panes; Output window; status bar; and debugger panes for threads (selectable tid list marked with the current tid), breakpoints (count/list, click to jump, `x` to remove), registers and stack.

- Syntax-highlighted, clickable pseudocode: click highlights an identifier everywhere, double-click or `N` renames, `Y` retypes, `F5` re-decompiles, `Ctrl+G` jumps to an address, `Tab` toggles pseudocode/listing, and the cursor stays in sync between views
- Xrefs dock tab (`View → Cross-references`) lists cross-references to/from the selected address or function (instruction targets, RIP-relative data reads and script `extra_xrefs`), with click-to-navigate; the same helpers are safe on an empty database
- Dialogs for jump, find, find bytes (hex or ASCII pattern with `??` wildcards, shared MCP `dc_search_bytes` parser/matcher, `Ctrl+Shift+F`), rename, retype, patch bytes (raw hex bytes via the same validation/bounds checks as MCP `dc_patch_bytes` / Python `patch_bytes`, recomputes listing/pseudocode and marks `| modified`; there is no assembler encode path, so no Assemble action), about and the plugins list
- With no file open, a curated demo database is shown (`src/sample.rs`): `main`, `check_license`, `decode_payload`, `copy_user_input` and `_start`, with hand-paired listing and pseudocode
- Theme code adapted from HexCraft (`src/gui/theme.rs`, `src/gui/desktop.rs`): `light_visuals()` (darker warn/error/link colours), `UiColors`, and System/Dark/Light `ThemePreference` with `gsettings` system-theme detection on Linux
- **Settings persistence** (`src/settings.rs`, wired in `src/gui/app.rs` and `src/main.rs`): theme, backend, `syntax`/`att_syntax` flags, `assembler_override` (auto-detect when empty/absent; set via Options → Assembler override...), current view, pane visibility (`show_functions`/`show_output`/`show_types`), bookmarks, and window width/height. Loaded at startup via `Settings::load`/`path_from_env()` (`$DC_SETTINGS`, else `$XDG_CONFIG_HOME/decompilation-craft/settings.txt`, else `$HOME/.config/decompilation-craft/settings.txt`, else `./.decompilation-craft-settings.txt`) and saved on settings changes, bookmark toggles and on exit (`save_settings()`/`on_exit`)

### Command line

Headless modes need no window; `--help` lists them:

```sh
decompilation-craft FILE                                   # open the GUI on FILE
decompilation-craft --dump-pseudocode FILE                 # listing + pseudocode to stdout
decompilation-craft --dump-pseudocode FILE --backend ID --libmatch FILE --pdb FILE --plugin FILE.so
decompilation-craft --dump-pseudocode FILE --att --ssa      # AT&T listing + SSA dump
decompilation-craft --dump-config FILE --assembler "LLVM / Clang 'as'"  # override detected assembler
decompilation-craft --export-decompiled FILE --out out.c    # indented decompiled C to one file
decompilation-craft --export-decompiled FILE --export-dir DIR   # one .c per function, plus all.c
decompilation-craft --export-decompiled FILE --export-json out.json  # JSON export
decompilation-craft --export-pdf FILE [--out OUT.pdf] [--backend ID]  # all functions as PDF (default out: decompiled.pdf)
decompilation-craft --print-decompiled FILE [--backend ID]  # all functions via the system print command
decompilation-craft --load-plugin FILE.so [--file DB]      # run a native plugin against the demo database (or DB), printing agree/run/decompile results
decompilation-craft --list-plugins [DIR]                   # list *.dcplugin manifests in DIR (default ".")
decompilation-craft --idc SCRIPT.idc [--file DB]           # run an IDC script against DB (or the demo database)
decompilation-craft --python SCRIPT.py [--file DB]         # run an IDAPython script against DB (or the demo database; see docs/PYTHON_API.md)
decompilation-craft --debug-run FILE                       # ptrace session: stops, registers, stack, exit
decompilation-craft --debug-run FILE --breakpoint main     # ... with a breakpoint (main or 0xADDR, repeatable)
decompilation-craft --debug-gdb 127.0.0.1:1234 [--arch x86_64|aarch64] [--breakpoint 0xADDR]...  # QEMU gdbstub session
```

Backends for `--dump-pseudocode` (and `--export-decompiled`/`--export-pdf`/`--print-decompiled`): `hexrays|ghidra|cpp|java|kotlin|scala|csharp|vb6|rust|swift|objc|dart|go|pascal|ada|basic|javascript|fortran|cobol`. `--dump-pseudocode`/`--export-decompiled`/`--export-pdf`/`--print-decompiled` also accept `--libmatch FILE`, `--pdb FILE` and `--plugin FILE.so`. `--idc SCRIPT.idc [--file DB]` runs against DB, or the demo database when `--file` is omitted. With no `--out`/`--export-dir`/`--export-json`, `--export-decompiled` prints to stdout; a bare `--export-json` writes `decompiled.json`. `--ir` prints the pre-SSA IR instead of pseudocode (`--ssa` takes precedence over `--ir`). `--plugin-dir DIR` and `--header FILE` are also accepted (repeatable) by the dump/export modes. x86 listings can be shown in AT&T syntax (`--att`, also `--syntax att`; GUI toggle — visible only for x86 databases). `FILE` may be `-` to read stdin in the dump/export modes (`--debug-run` needs a real executable path). `--assembler NAME` (repeatable, last wins; `auto` clears) overrides the detected assembler label in `--dump-config` and all dump/export modes; recognized presets are `"GNU AS"`, `"LLVM / Clang 'as'"`, `"MASM"`, `"NASM"`, `"FASM"`, `"TASM"`, and any custom printable-ASCII name (≤ 64 bytes) is allowed (GUI: Options → Assembler override...). Precedence: `--assembler` > settings `assembler_override` > loader detection; `.dcproj` files do not store an assembler label.

## Keyboard shortcuts

| Keys | Action |
|---|---|
| `F5` | Decompile the current function again |
| `Tab` | Cycle Pseudocode → Listing → SSA views |
| `Ctrl+G` | Jump to address |
| `N` | Rename identifier under the cursor |
| `Ctrl+C` | Copy pseudocode (only when no text field has focus) |
| `Ctrl+P` | Print the current view |
| Arrows | Navigate lines |

## Build and run

Requires `cargo-1.97` (the only supported toolchain):

```sh
cargo-1.97 run                              # GUI with the demo database
cargo-1.97 run -- path/to/file              # GUI with a file open
cargo-1.97 run -- --dump-pseudocode FILE
cargo-1.97 build --release
```

The GUI, format loaders, disassemblers and decompilers build on Linux, macOS and Windows. The native debugger backends are ptrace on Linux, the Win32 Debug API on Windows and Mach on macOS (best effort, unverified on a Mac), with a stub elsewhere; the portable GDB-remote backend works on all three. The native plugin loader uses `dlopen` on Unix and `LoadLibrary` on Windows.

On Debian/Ubuntu the GUI needs the eframe/X11/Wayland development packages `libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev pkg-config`.

### App icon

The window and taskbar icon is compiled into the program from `packaging/icons/` (the macOS grid variant in `packaging/macos/` on macOS). What a file manager or launcher shows depends on the system:

- **Windows:** the build embeds `packaging/windows/decompilationcraft.ico` in the `.exe` (via `build.rs`/winresource; without a resource compiler it is a warning, not an error).
- **Linux, BSD:** the compiled-in window icon is used by the window manager; there is no `--install-desktop` helper, so launcher/menu entries are up to your packaging.
- **macOS:** the compiled-in icon uses the Apple-grid variant (`packaging/macos/icon.png`); there is no bundle script yet.

`packaging/icons.sh` regenerates the raster icons after `docs/icon.svg` or `docs/icon-small.svg`, the simpler drawing for 64 px and below, changes. Source art reused from HexCraft.

## Tests and quality gates

```sh
cargo-1.97 test --locked --all-targets
cargo-1.97 fmt --check
cargo-1.97 clippy --all-targets --locked
```

Tests live in `tests/` (2 `#[cfg(test)]` blocks / 2 `#[test]` remain in `src/`, in `src/export.rs` and `src/decompiler/semantics.rs`): `tests/` currently has 232 `.rs` files, including 17 migrated unit suites in `tests/*_unit_lib.rs` (debugger, decompilers, formats, IDC/PDF, IR/ABI, ISA, leftover-ISA, plugins, RTTI/SEH and symbols, exercised through the public library API) alongside the CLI/end-to-end suites in `tests/`. Together they cover decoder encodings, the tokenizer, the lifter, ELF loading, DWARF and PDB (against a synthetic MSF container), the LibMatch matcher, the demanglers, and a headless egui smoke test that draws the app. The headless CLI modes above (`--dump-pseudocode`, `--export-pdf`, `--print-decompiled`, `--idc`, `--load-plugin`, `--debug-run`, `--debug-gdb`) are the end-to-end evidence for the library without a display.

## Architecture

Established vs research modules, the decompilation pipeline (formats -> ISA -> IR -> SSA -> per-backend frontends), and the rules for new work are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (modelled on RetDec's pipeline split and Snowman's core/UI separation).

## Project layout

```
Cargo.toml
src/
  main.rs, lib.rs                     entry points: GUI and headless CLI modes (lib.rs: pub mod databases/debugger/debugger_gdb/decompiler (re-exported as decompilers)/disassembly/formats/gui/isa/mcp/model/pdf/plugins/print/sample/scripting/settings/signatures/symbols/unpackers, ir via #[path])
  gui/app.rs, gui/theme.rs, gui/desktop.rs, gui/mod.rs   egui UI: views, docks, dialogs, debugger panes; theme/desktop (crate::app/theme/desktop re-exported in lib.rs)
  settings.rs                         settings persistence (theme/backend/syntax/assembler_override/view/panes/bookmarks/window size; Settings::load/save)
  sample.rs                           curated demo database (hand-paired listing + pseudocode)
  model.rs                            shared database model
  disassembly/pseudocode.rs, disassembly/abi.rs   pseudocode text/tokenizer, ABI helpers (re-exported as crate::pseudocode/crate::abi)
  disassembly/seh.rs                  SEH/unwind recovery (PE .pdata, DWARF .eh_frame/.eh_frame_hdr; re-exported as crate::seh)
  disassembly/rtti/{mod,msvc,delphi,layout}.rs   RTTI recovery (Itanium typeinfo, MSVC TypeDescriptor/COL, Delphi VMT, layout; re-exported as crate::rtti*)
  formats/mod.rs                      BinaryFormat trait + loaders() registry (35 loaders) + format_ids() (+com)
  formats/elf.rs, pe.rs, macho.rs     ELF, PE, Mach-O loaders
  formats/coff.rs (COFF+ECOFF), aout.rs, bout.rs, omf.rs, pef.rs, som.rs, ne.rs, lx.rs, vxd.rs, te.rs, com.rs, xcoff.rs, dotnet.rs,
  formats/dex.rs, apk.rs, java.rs, vb.rs, wasm.rs, bitcode.rs, ihex.rs, srec.rs, amiga.rs, gb.rs, nes.rs (iNES), raw.rs, archive.rs, inflate.rs, go_pclntab.rs, tekhex.rs, tp_exe.rs, tpu.rs   remaining loaders
  databases/{ida_db,ghidra_db,project}.rs   IDA/Ghidra DB imports + .dcproj save/load (re-exported as formats::ida_db/ghidra_db and crate::project)
  unpackers/{mod,upx,lzma}.rs         content unpackers: UPX native NRV2B/D/E + LZMA (decompress_block/decompress_upx_lzma) with system `upx -d` fallback, raw LZMA1 decoder
  isa/mod.rs                          Isa trait + by_id/names registry (105 ids, 0 `(stub)` labels — every registered ISA has a subset decoder)
  isa/*.rs                            subset disassemblers (x86_64, i8086, aarch64, arm32, riscv, loongarch, nds32, nanomips, mips, mips16, micromips, mdmx, mips_dsp, mipsx, s390x, score, pru, alpha, hppa, vax, ppc, pdp11, sh4, avr8, m68k, sparc, spu, m6502, m6800, i8048, i8051, i8085, bpf, cp1600, cr16, cris, dalvik, d10v, d30v, fr30, frv, h8300, hcs08, hcs12, microblaze, m8c, m32r, mmix, mn10200, mn10300, moxie, mcs96, pic, msp430, toy, z80, data, xstormy16, dlx, i860, lm32, m32c, mcore, nios2, pj, rl78, rx, tilegx, w65, xc16x, z8k, iq2000, mt, wasm, ip2k, mep, or1k, sm83, tic54x, arc, xtensa, hexagon, m16c, v850, tricore, ia64, jvm, cil, vb_pcode)
  decompiler/ir.rs                    shared decompiler IR (values/blocks/statements) for all ISAs/backends (#[path]-re-exported as crate::ir)
  decompiler/mod.rs                   DecompilerBackend trait, by_id/all registry (incl. basic), SSA helpers; Hex-Rays/Ghidra canonical styles
  decompiler/pattern.rs, jumptables.rs   pattern lifter (x86) + generic IR lifter (other ISAs); validated jump-table resolution primitives
  decompiler/ssa.rs, cfg.rs, passes.rs, semantics.rs, types.rs   SSA lift/format, CFG structuring/passes/semantics/types
  decompiler/bytecode/{cil,pcode,webasm}.rs   CIL (.NET), VB5/VB6 p-code and WebAssembly decompilers (re-exported as decompilers::cil/pcode/webasm)
  decompiler/frontends/*.rs           language frontends (ada, basic, cobol, cpp, csharp, dart, fortran, go, java, javascript, kotlin, objc, pascal, rust, scala, swift, vb6); Hex-Rays/Ghidra styles live in decompiler/mod.rs
  mcp.rs                              MCP stdio server (--mcp; dc_* tools for AI agents, see docs/MCP.md)
  symbols/dwarf.rs, pdb.rs, demangle/, stabs.rs   DWARF, PDB, demangling (Itanium/MSVC/Rust v0/Go/Ada subsets + minimal Swift, wired at load), STABS
  scripting/idc.rs, scripting/idc_host.rs, scripting/mod.rs, scripting/python_host.rs   IDC interpreter + Database host (--idc; re-exported as crate::idc/idc_host) + --python broker host
  pdf.rs, print.rs                    minimal PDF 1.4 writer, system printing (Ctrl+P / --print-decompiled)
  signatures/{libmatch,sigclient,sigserver,sigbin}.rs  LibMatch-style (FLIRT-compatible format) .siglist matcher, SigClient/SigServer, .sigbin application
  plugins/{mod,builtins,native,wine}.rs   IDA/Hex-Rays-style plugin traits, manifests, native C-ABI host, Wine host bridge
  debuggers/debugger.rs, debugger_linux.rs, debugger_win.rs, debugger_macos.rs, debugger_gdb.rs, debugger_stub.rs   debugger backends: dispatch (crate::debugger via #[path]), Linux ptrace, Windows Debug API, macOS Mach (best effort), QEMU gdbstub (crate::debugger_gdb), stub elsewhere
signatures/flirt.siglist              documented .siglist text format + built-in signatures
plugins/examples/sample_plugin.rs     native plugin sample (rustc --crate-type cdylib)
tools/wine-ida-shim/                  Wine shim for native IDA plugin DLLs (ida64.exe) + coverage report
packaging/                         platform icons (icons/, macos/, windows/) + icons.sh regeneration
docs/ARCHITECTURE.md, IDA_PLUGIN_COMPAT.md   architecture notes, Wine-shim/IDA plugin compatibility
docs/screenshot.png, docs/icon.png, docs/icon.svg   GUI screenshot + app icon (embedded at top of README)
python/dc_runner.py, dc_broker.py     --python subprocess runner + broker (host spawns `python3 -u -m dc_runner`)
python/ida/*.py                       IDA-API shims (idaapi, idautils, idc, ida_*; runner puts python/ida/ on sys.path)
python/ghidra/*.py                    Ghidra-API shim package over the same broker (see docs/GHIDRA_API.md)
tests/                                     232 .rs files: integration and CLI suites, incl. 17 migrated unit suites in tests/*_unit_lib.rs (exercised through the public library API); 2 #[cfg(test)] blocks remain in src/ (src/export.rs, src/decompiler/semantics.rs)
tests/common/{mod,classfile}.rs       shared test helpers (adopted via mod common;)
```

## Limitations

- The pattern lifter is best-effort: it targets `gcc -O0` shapes, loops come out as goto, AArch64/MIPS are listing-level with degraded pseudocode, and i386 rides the x86-64 decoder.
- Type inference is scalar and flow-insensitive: integer/pointer evidence plus `float`/`double` from typed IR and scalar x86 SSE, AArch64 FP and RISC-V F/D instructions (`tests/types_fp_lib.rs`). Packed/vector FP, x87, half precision, `long double` and `float*`/`double*` pointer-to-type are not modelled, and DWARF/PDB types are only partial priors/layouts.
- The pattern lifter is primary; `src/decompiler/microcode.rs` is a Hex-Rays-style typed microcode engine over our IR (iterative reaching definitions/liveness/propagation/simplification to a bounded fixpoint, natural-loop analysis, and the SDK integer/carry/flag, control, stack and FP opcode groups plus `mop_str`/`mop_a`/`mop_l`/`mop_c` operand kinds; `m_jnz`..`m_jle` stay represented as `Cmp`+`Jcnd`), not Hex-Rays microcode, with no ctree or microcode→C path. A microcode export path (host IR encoder -> `api microcode` verb -> shim `mba_t` builder, stepwise probe PASS) feeds plugin optin/optblock handlers; the demo database's pseudocode is hand-written to show the target look.
- LibMatch matching reads the text `.siglist` format and binary `.sig` files (`src/signatures/sigbin.rs` parser + apply path).
- PDB support covers publics, modules, C13 line info and TPI type reconstruction (`local_types` sizes/fields/offsets with bitfield widths, enum enumerator values in `enumerators`, alias sizes/fields, and named/derived pointer/array/modifier types). Still partial/missing: C11 module-local symbols, OMAP/FPO/section-header streams, PDB Info/GUID matching, full C++ base/method/vtable layout application, bit positions within bitfield storage units in `LocalType`, and legacy 16-bit TPI leaves.
- DWARF location lists are evaluated (`eval_loc_list` over `.debug_loc`/`.debug_loclists`); only simple location expressions decode (`fbreg`/`reg`/`breg`/`addr` with optional `plus_uconst`/`deref`/`piece` steps) — other forms leave the local listed by name only. Parsed `name@loc` locals feed lifter variable naming via `parse_debug_locals` (exact fbreg/reg/breg forms).
- Native plugins use the documented C ABI, not IDA's C++ ABI; real IDA DLLs go through the Wine shim's v1 limits below.
- No registered ISA is a stub: `isa::names()` has 0 `(stub)` labels (105 ids) and every ISA in `src/isa/` has a subset decoder; out-of-subset encodings within a decoder may still fall back to `.inst` words.
- Wine-shim IDA plugins (v1): `plugin_t` lifecycle plus the exported IDA API surface (1787 exports in `tools/wine-ida-shim/ida64.def`; core APIs implemented/host-forwarded, remaining exports generic-forwarded via `api generic ...` with safe per-kind defaults — zero `STUB_` macros in `shim.c`); 32-bit (EA32) plugins load through the `ida.exe` shim variant (EAs/pointers truncated to 32 bits), and Hex-Rays decompile callbacks use the verified variadic ABI (`hxe_print_func`=13, `hxe_func_printed`=14, `hxe_text_ready`=109, `hxe_interr`=11) — the full Hex-Rays decompile path is still partial (some hexdsp codes unmodelled; see [docs/IDA_PLUGIN_COMPAT.md](docs/IDA_PLUGIN_COMPAT.md)).
- Native debugger backends: Linux ptrace (x86-64 ELF; spawn or attach-by-pid, multi-threaded with selectable tids, int3 breakpoints and DR0–DR3 hardware watchpoints are implemented), Windows Win32 Debug API (x86-64 PE; tracked threads with the stopped thread auto-selected — manual `select_thread` unsupported — and `OutputDebugString` text drained via `take_logs()`) and macOS Mach — the macOS backend is best effort and unverified on a Mac and debugs the main thread only (see `src/debuggers/debugger_macos.rs`); elsewhere the native backend is a stub that explains itself, and attach-by-pid is available on the Linux, Windows and macOS native backends (GUI Attach by PID; no headless attach mode). The QEMU gdbstub backend covers remote/foreign targets (its wrapper reports a sole placeholder tid 0); its step-over/step-out use a temporary breakpoint at the resume/return address when one can be determined (caller hint or local decode for step-over, the current frame's return address for step-out) and otherwise fall back to a plain single-step.
- Java/C#/VB inputs have best-effort bytecode/p-code loaders (stored JAR entries only; VB6 header walk is validated (VB5!/GUID/project/object-table checks) with best-effort and sweep fallbacks); VB p-code bodies decompile through `bytecode::pcode`, while the Java/Kotlin/Scala/C#/native-VB/Rust/Swift/Objective-C/Dart/Go/Pascal/Ada/BASIC/JavaScript/Fortran/COBOL output backends are flavours over the shared IR lifter.

## License

MIT OR Apache-2.0 (dual licensed, same as egui/eframe).
