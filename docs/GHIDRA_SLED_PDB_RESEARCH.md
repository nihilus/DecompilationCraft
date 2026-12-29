# Ghidra SLED/SLEIGH and Microsoft CodeView/PDB — upstream research

Research only (no code changes). Evidence gathered with `gh` against
`NationalSecurityAgency/ghidra` and the named GitHub repos on 2027-01-01
(account `nihilus`, `timeout 50` per call). File sizes in the `contents`
API are bytes; "lines" were counted from raw-content fetches. One
`getsentry/pdb` README call hit the 50 s limit and was recovered with a
detached `setsid nohup` fetch (`rc=0`). Anything not returned by `gh` is
marked unverified.

## 1. Ghidra SLED / SLEIGH

### What SLED is

SLED ("Specification Language for Encoding and Decoding", Norman Ramsey
and Mary F. Fernández, *ACM TOPLAS* 1997) specified bidirectional
bit-encoding ↔ assembly-statement translation (New Jersey Machine-code
Toolkit). **Ghidra does not use SLED as its active language**: SLEIGH is
its successor. `GhidraDocs/languages/manuals/sleigh.md:58-82` ("History")
and `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.hh:217-223` say
SLEIGH derives its name from SLED; the direct predecessor was a Ghidra
SLED implementation for disassembly, and SLEIGH adds **semantic
descriptions (p-code, an RTL)** borrowed from SSL/UQBT (Cifuentes).
`sleigh.md:102-120`: SLEIGH is step one of the decompiler — it couples
disassembly to initial IR (p-code) translation.

There is no `sled.*` file in `decompile/cpp`. SLED remnants in Java are
`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/generic/SledException.java`
(53 lines) plus the 19-file `.../processors/generic/` package
(`ConstructorPcodeTemplate.java`, `Offset.java`, `UnimplementedConstructor.java`,
etc.) and glossary/help pages. The working language and compiler are **SLEIGH**.

### Source-file inventory (exact paths from `gh`)

| Path (all under `NationalSecurityAgency/ghidra`) | Lines | Role |
|---|---:|---|
| `GhidraDocs/languages/manuals/sleigh.md` | 258 | SLEIGH manual; history, P-code intro, TOC |
| `Ghidra/Features/Decompiler/src/decompile/cpp/sleigh.hh` / `sleigh.cc` | 534 / 789 | Main engine: `PcodeCacher` (L41), `DisassemblyCache` (L106), `SleighBuilder` (L136), `Sleigh` (L167); `oneInstruction()` → `PcodeEmit`; docs at L209-310 |
| `.../cpp/sleighbase.hh` / `sleighbase.cc` | 96 / 396 | Base `.sla` loader: `SleighBase::decode` (L351-386) reads `<sleigh>` root, spaces, symbol table; `FORMAT_VERSION = 4` (`slaformat.cc:21`) |
| `.../cpp/slaformat.hh` / `slaformat.cc` | 205 / 258 | `.sla` element/attribute IDs, `FormatEncode` / `FormatDecode` |
| `.../cpp/slgh_compile.hh` / `slgh_compile.cc` | 490 / 4091 | SLEIGH compiler: `SleighCompile::process` (L2479: `checkNops`, `checkConsistency`, `checkLocalCollisions`, `buildPatterns`, `buildDecisionTrees`, `buildXrefs`), `run_compilation` (L3774: parse → process → `sla::FormatEncode`), `main` (L3926: `-a`, `-y`, `.slaspec`→`.sla`) |
| `.../cpp/slghparse.y` / generated `slghparse.cc` | 592 / 183,750 B | Bison grammar / generated parser |
| `.../cpp/slghscan.l` / generated `slghscan.cc` | 672 / 99,579 B | Flex lexer (preprocessor, `@include`) / generated scanner |
| `.../cpp/slghpatexpress.cc`, `slghpattern.cc`, `slghsymbol.cc` | 1702 / 999 / 2646 | Pattern constraint expressions, match patterns/decision trees, symbol table |
| `.../cpp/translate.hh`, `semantics.cc`, `grammar.y`, `inject_sleigh.cc` | 647 / 1165 / 1615 / 577 | `Translate` interface, semantic-section p-code parser, p-code grammar, injection |
| `.../cpp/sleigh_arch.cc`, `Makefile` | 638 / 355 | Ghidra-arch glue; `SLEIGHVERSION=sleigh-2.1.0` (L7), `SLEIGH=` (L99), `SLACOMP=slgh_compile slghparse slghscan` (L106), `sleigh_dbg`/`sleigh_opt` (L251-255), `libsla.a` (L268) |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/pcodeCPort/slgh_compile/SleighCompile.java` | 1924 | Pure-Java SLEIGH compiler (ANTLR) |
| `.../src/main/antlr/ghidra/sleigh/grammar/SleighParser.g`, `SleighCompiler.g` | 592 / 1833 | ANTLR parser / tree grammar for the Java compiler |
| `.../src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`, `SleighLanguageProvider.java`, `SleighLanguageFile.java` | 1523 / 485 / 551 | Runtime `.sla` load and language provisioning |
| `.../src/main/java/ghidra/app/plugin/processors/generic/SledException.java` | 53 | Legacy SLED exception class |

### How `.slaspec` / `.sinc` become decoder + IR semantics

1. A processor's `.slaspec` (with `@include "*.sinc"` — e.g.
   `Ghidra/Processors/x86/data/languages/x86-64.slaspec` includes
   `x86.slaspec`, found via `gh search code`) defines endianness,
   address spaces, tokens/fields, context variables, constructors
   (bit pattern + display + disassembly actions + semantic section),
   tables and p-code macros.
2. `sleigh_opt` (`slghscan.l` → `slghparse.y` → `slgh_compile.cc`) expands
   includes/macros, validates constructors (`process()`), builds match
   patterns and decision trees (`buildPatterns()`, `buildDecisionTrees()`),
   and emits a binary `.sla` (`sla::FormatEncode`, `FORMAT_VERSION = 4`;
   optional `-y` XML debug form via `XmlEncode`).
3. At runtime `Sleigh::initialize` (`sleigh.cc:531-542`) and
   `SleighBase::decode` (`sleighbase.cc:351-386`) ingest `.sla`;
   `Translate::oneInstruction` walks the decision tree with a
   `ParserWalker` and `ContextDatabase` (context variables), emits
   assembly via `AssemblyEmit` and p-code ops via `PcodeEmit`
   (`sleigh.hh:400-470`). P-code is the RTL consumed by the C++
   decompiler's data-flow engine (`semantics.cc`, `grammar.y`,
   `ifacedecomp.cc`), not by the Java compiler.

### Closest analogue in DecompilationCraft

- `src/isa/` — 90 files, **57,639 lines** total of hand-written Rust
  decoders (e.g. `x86_64.rs` 1969, `arm32.rs` 2468, `aarch64.rs` 1371,
  `riscv.rs` 1083, `mips.rs` 418). `src/isa/mod.rs:103` defines
  `pub trait Isa { fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction>; }`
  and `by_id()`/`names()` registry. Decoders produce textual `Instruction`
  (mnemonic + operands + `InstrKind`), **not** p-code.
- `src/decompiler/ir.rs` (2119 lines) defines the shared IR (`IrType`,
  `BinOp`, `UnOp`, `IrExpr`, `IrValue`, `IrStmt`, `IrBlock`,
  `IrFunction`); `src/decompiler/mod.rs:36-48` (`decompile_ir`) calls
  `pattern::lift_ir_with_database`, then `passes::run_default_passes` and
  `semantics::recognize_idioms` (555 lines); `ssa.rs` is 2587 lines.
  x86 uses a text-pattern lifter (`pattern.rs`, `mod.rs:66-72`); other
  ISAs render from generic IR. `Cargo.toml` has only `eframe` and `rfd`
  (plus `winresource` build dep) — no parser generators, FFI, or JVM.
- **Analogy:** `src/isa/*.rs` + `pattern.rs` play the role of SLEIGH's
  decoder/semantic spec, and `src/decompiler/ir.rs` plays p-code's role,
  but the split is per-ISA Rust code plus a textual lifter instead of a
  declarative bit-pattern/RTL specification compiled to a single IR.

### Can we adopt SLED/SLEIGH?

- **No direct adoption.** Ghidra's compiler is C++ (`slgh_*`, bison/flex)
  or Java/ANTLR; `docs/GHIDRA_API.md` explicitly records "no JVM, no
  Ghidra Project, no JPype". `libsla.a` is C++ with no Rust bindings in
  this crate.
- **Rust SLED/SLEIGH compiler port (not pragmatic):** porting
  `slgh_compile.cc` (4091), `slghpatexpress.cc` (1702),
  `slghpattern.cc` (999), `slghsymbol.cc` (2646), plus lexer/grammar and
  semantic checks, is a multi-month, spec-scale effort with no local
  `.slaspec` corpus.
- **Precompiled `.sla` + Rust SLEIGH interpreter (feasible in principle,
  still large):** `.sla` is a documented, versioned binary format
  (`slaformat.hh/cc`, `sleighbase.cc:351-386`, FORMAT_VERSION 4). A Rust
  reader + decision-tree/ParserWalker/ContextDatabase + `PcodeEmit` that
  maps p-code ops onto `IrExpr`/`IrStmt` avoids the compiler and JVM and
  could reuse Ghidra's Apache-2.0 `.sla` files; realistically thousands
  of Rust lines, plus an external build step to produce `.sla` from
  `.slaspec`, and substantial mapping from p-code's varnode/temporary
  model to our IR. Feasibility is **architectural, not a quick win**.
- **Practical borrow:** steal the *design* (constructor tables, field
  tokens, context variables, explicit RTL lowering) incrementally,
  starting with the ISAs that matter most, rather than the compiler.

## 2. Microsoft CodeView / PDB

### Ghidra's PDB support (exact paths from `gh`)

`Ghidra/Features/PDB` contains a Java-native reader in
`src/main/java/ghidra/app/util/bin/format/pdb2/pdbreader/`: **98 files**
at top level, **17** in `msf/`, **280** in `symbol/`, **196** in
`type/` (**591 Java files**). The older `.../format/pdb/` holds
`ApplyDataTypes.java` (9028 B), `ApplyEnums.java`, `ApplyFunctions.java`,
`ApplyLineNumbers.java`, `ApplySourceFiles.java`, `ApplyStackVariables.java`,
`ApplySymbols.java`, `ApplyTypeDefs.java`, `PdbParser.java` (36,155 B,
native-PDB wrapper). `Ghidra/Features/PDB/src/main/java/pdb/symbolserver/`
implements HTTP/local/same-dir symbol servers (`SymbolServer.java`,
`HttpSymbolServer.java`, `SymbolServerService.java`, etc.).

| File (under `.../pdb2/pdbreader/`) | Lines | Role |
|---|---:|---|
| `msf/MsfParser.java`, `msf/Msf700.java`, `msf/MsfDirectoryStream700.java`, `msf/MsfFreePageMap700.java` | 67 / 135 / 83 / 70 | MSF 2.00 vs 7.00 detection; 7.00 page sizes 0x200–0x2000 (`Msf700.java:70-95`); multi-page directory page-number list (`MsfDirectoryStream700.java:56-82`); FPM pages spaced `pageSize` apart (`MsfFreePageMap700.java:44-68`) |
| `msf/MsfStream.java`, `msf/MsfStreamTable700.java`, `msf/MsfFreePageMap.java` | 299 / 49 / 4735 B | Stream page mapping, stream table, FPM base |
| `PdbParser.java`, `Pdb700.java`, `AbstractPdb.java`, `PdbIdentifiers.java` | 150 / 74 / 771 / 112 | PDB 2.00/4.00/7.00 dispatch (VC2..VC140 IDs, `PdbParser.java:37-48`), stream 1 `PdbInfo` header (version/signature/age/GUID, `Pdb700.java:52-71`, `AbstractPdb.java:40,655-685`), lazy `deserializeSubstreams` (L524-560) |
| `NameTable.java` | 305 | Named-stream map (`/names`, `/TPI`, `/IPI`, ...) from stream 1 |
| `PdbDebugInfoParser.java`, `PdbDebugInfo.java`, `PdbNewDebugInfo.java`, `DebugData.java`, `DebugHeader.java` | 111 / 691 / 357 / 576 / 94 | DBI stream 3 dispatch (DBI41..DBI110 → `PdbNewDebugInfo`), ModInfo, section contributions, optional debug-header streams; FPO/OMAP/section headers/xdata/pdata (partly lazy or commented out in `DebugData.java:232-279`) |
| `Module.java`, `C11Lines.java`, `C13SectionIterator.java`, `LinesC13Section.java`, `C13LineRecord.java`, `FrameDataC13Section.java` | 430 / 307 / 3733 B / 1891 B / 3814 B / 35 | Per-module C11/C13 subsections (lines, file checksums, string tables, frame data, inlinee/source/type maps) |
| `PublicSymbolInformation.java`, `GlobalSymbolInformation.java`, `SymbolRecords.java`, `SymbolParser.java`, `symbols/*` (280 files) | 423 / 81 / 396 / 704 | GSI hash/address/thunk/section maps, full CodeView symbol-record classes |
| `TypeProgramInterface.java`, `TypeProgramInterfaceParser.java`, `TypeParser.java`, `types/*` (196 files) | 605 / 144 / 19131 B | Full TPI/IPI type graphs (LF_* leaf classes, field lists, pointers, member functions) |

### Notable GitHub implementations (verified via `gh search repos` / `gh api repos`)

| Repo | Stars | Lang | Archived | Last push | Description (as returned) |
|---|---:|---|---|---|---|
| `microsoft/microsoft-pdb` | 1930 | C++ | yes | 2023-04-27 | "Information from Microsoft about the PDB format… help the CLANG/LLVM community get onto Windows" |
| `wbenny/pdbex` | 914 | C++ | no | 2025-06-18 | "pdbex is a utility for reconstructing structures and unions from the PDB into compilable C headers" |
| `horsicq/PDBRipper` | 908 | C++ | no | 2027-01-01 | "PDBRipper is a utility for extract an information from PDB-files." |
| `MolecularMatters/raw_pdb` | 788 | C++ | no | 2026-06-24 | "A C++11 library for reading Microsoft Program DataBase PDB files" |
| `getsentry/pdb` | 470 | Rust | no | 2026-03-23 | "A parser for Microsoft PDB (Program Database) debugging information" (Apache-2.0 / MIT; `willglynn/pdb` redirects here) |
| `moyix/pdbparse` | 348 | Python | no | 2024-07-30 | "Python code to parse Microsoft PDB files" |
| `microsoft/pdb-rs` | 84 | Rust | no | 2026-10-30 | "Tools and documents for working with Microsoft PDB files, in Rust" (MIT; workspace with `ms-pdb-msf`, `ms-pdb`, `ms-pdb-msfz`, `pdbtool`, `docs/index.md`) |

`getsentry/pdb/src/` files (byte sizes from `contents`): `msf/mod.rs`
(16,775), `msf/page_list.rs` (8268), `dbi.rs` (23,567), `framedata.rs`
(18,567), `omap.rs` (24,242), `pdb.rs` (21,768), `pdbi.rs` (7339),
`pe.rs` (19,627), `source.rs` (6631), `modi/c13.rs` (63,233),
`symbol/mod.rs` (76,610), `symbol/constants.rs` (24,305),
`tpi/data.rs` (38,352), `tpi/mod.rs` (19,540), `common.rs` (42,230).
`msf/mod.rs:32-33,135,157-192` validates page numbers against `pages_used`
and walks two-level directory page lists.

**Not found / unverified:** `microsoft/pdb`, `WolverinDEV/pdb-rs`,
`gimli-rs/pdb`, `salsify/pdbparse` returned 404 on `gh api repos/...`;
no `gallantlab` PDB repo appeared in `gh search repos`. Do not cite them.

### Comparison with `src/symbols/pdb.rs`

Our module parses: MSF 7.00 superblock/directory/streams (`parse`);
DBI ModInfo names, per-module SC contribs, GSI stream indices, optional DBG
header stream indices (`parse_dbi`, `parse_dbg_header`); GSI hash-framed
sequential symbol records `S_PUB32` (0x110e), LDATA/GDATA/LTHREAD/GTHREAD,
LPROC/GPROC (+ `_ID`), `S_UDT` (0x1108) (`parse_gsi`); TPI/IPI named leaves,
`LF_FIELDLIST` enumerators/members, synthesized derived names, and TPI type
reconstruction (`collect_tpi`, `record_derived`, `synthesize_derived`,
`reconstruct_types`/`apply_types`: aggregate/union/enum/alias/named-array
sizes, fields/offsets, bitfield widths and enum values); C13
`DEBUG_S_LINES` + `FILE_CHECKSUMS` + `STRING_TABLE`
(`parse_module_c13_lines`); PDBI stream-1 `/names` lookup
(`named_stream_candidates`). PE CodeView `RSDS`/`NB10` is read in
`src/formats/pe.rs` and sets `db.pdb_path`, auto-resolved beside the EXE in
`src/symbols/mod.rs`.

| Capability | Ghidra `pdb2` | `getsentry/pdb` | `microsoft/pdb-rs` | `src/symbols/pdb.rs` |
|---|---|---|---|---|
| MSF 2.00 + 7.00 | both (`MsfParser.java:48-62`) | 7.00 | 7.00 + MSFZ (`README.md`) | 7.00 only (`L66,82-88`) |
| FPM + page validation | FPM read (`MsfFreePageMap700.java`); page mapping (`MsfStream.java`) | `pages_used` validation, 2-level directory list (`msf/mod.rs:32,157`) | MSF crate read/write/modify | **none**; consecutive-block directory assumption (`L85-100`), no FPM |
| PDB stream 1 `PdbInfo` (version/sig/age/GUID) | `Pdb700.java:52-71`, `AbstractPdb.java:655-685` | `pdbi.rs`, `pdb.rs` | `pdb` crate | **no** header parse; stream 1 only probed as PDBI `/names` map (`L1433-1522`) |
| MSF page sizes | 512–8192 (`Msf700.java:70-95`) | 512–8192 | public docs | 512–4096 only (`L87-90`) |
| DBI / ModInfo / contribs / DBG header | full (`PdbNewDebugInfo.java`, `DebugData.java`, `DebugHeader.java`) | `dbi.rs` (692 lines) | `pdb` crate | names, SC contribs, DBG header indices (`L193-325`) — mostly **unapplied** to `Database` |
| C11 module symbols | `C11Lines.java`, `SymbolRecords.java`, `symbols/*` | `symbol/mod.rs` (76,610 B) | `codeview/`, `pdb/` | **not parsed** (`c11_size` only used as C13 offset, `L227-250`) |
| C13 line / file info | full subsection set (`C13SectionIterator.java`, `C13LineRecord.java`, …) | `modi/c13.rs` (63,233 B) | `pdb` crate | LINES + FILE_CHECKSUMS + STRING_TABLE (`L1264-1431`); applied via `apply_line_info` (L1225) |
| GSI publics / globals | hash maps + symbol records (`PublicSymbolInformation.java`) | `symbol/mod.rs`, `dbi.rs` | `pdb` crate | sequential record scan, 9 leaf kinds (`L327-405`) |
| TPI/IPI full type reconstruction | 196 `type/*.java` classes, `TypeParser.java` | `tpi/data.rs` (38,352 B), `primitive.rs` | `codeview/` | **partial** — named aggregate/union/enum/alias/named-array records reconstructed into `type_layouts` and applied to `local_types` (sizes, fields/offsets, bitfield widths, enum values in `enumerators`, derived pointer/array/modifier type names); base/method/vtable application, bit positions in bitfields, and legacy 16-bit leaves remain |
| OMAP / FPO / section headers | `DebugData.java:101-195,307-412` (some lazy/commented) | `omap.rs` (599), `framedata.rs`, `pe.rs` | `pdb` crate | **none**; `dbg_header` indices parsed but unused |
| Symbol-server lookup (RSDS GUID+age) | `pdb/symbolserver/*` | external (e.g. `ajkhoury/pdbfetch`, 51★ Go) | `pdbtool`? (unverified) | **none**; local path + same-dir `.pdb` only (`src/symbols/mod.rs:310-325`) |

### Concrete gaps (ranked by payoff)

1. **MSF robustness / FPM validation** — `pdb.rs:85-100` assumes directory
   page numbers fit the directory block and never reads FPM; page sizes
   8192 and multi-level directory lists fail. Validate pages against
   `pages_used`, read FPM700 (stride `pageSize`), use the directory
   stream's own page-list machinery (cf. `MsfDirectoryStream700.java:56-82`,
   `getsentry/pdb/src/msf/mod.rs:157-192`).
2. **PDB stream 1 `PdbInfo` header** — parse version/signature/age/GUID
   from stream 1 (`Pdb700.java:52-71`) and cross-check against PE RSDS
   (`src/formats/pe.rs:1578-1624`) before applying symbols; also gives
   PDB 2.00/4.00 vs 7.00 dispatch. (The "PDB stream 7" label refers to
   the v7.00 format; in MSF the PDB Info header is stream 1 and DBI is
   stream 3.)
3. **TPI/IPI type reconstruction — basic pass landed** — `apply_types`
   now merges reconstructed `PdbType` layouts into `local_types` (sizes,
   fields/offsets, `name:width` bitfield fields, alias/array sizes) and
   enum values into `enumerators`, with forward declarations upgraded by
   definitions and primitive/derived type names resolved. Remaining:
   base-class/method/vtable layout application, anonymous member
   flattening, full C++ qualified/nested naming, bit position within a
   bitfield storage unit in `LocalType`, and legacy 16-bit leaves
   (cf. Ghidra's `type/` 196 classes / `getsentry/pdb/src/tpi/data.rs`).
4. **C11 module symbols** — local variables, procedure frames, block
   scope, line numbers in C11 (`c11_size` at `pdb.rs:227-250` is skipped);
   enables local-name and stack-frame recovery.
5. **OMAP / section headers / FPO** — `dbg_header` (`pdb.rs:300-325`)
   stores stream indices but nothing consumes them; required for
   optimized MSVC binaries where RVA ≠ section:offset.
6. **Symbol-server lookup** — extend `src/symbols/mod.rs:310-325` with
   symsrv URL construction (`<server>/<name>/<GUID><age>/<name>` and
   compressed `file.pd_`) or delegate to a small HTTP client; no
   external crate today.
7. **GSI hash correctness & contribs** — `parse_gsi` scans sequentially
   without validating hash records/bitmap; `module_contribs` is populated
   but unused.

## 3. Applicability to DecompilationCraft (ranked, honest)

1. **Borrow from `getsentry/pdb` ideas, write pure Rust in `src/symbols/pdb.rs`** — highest payoff,
   no new dependencies required. Fix FPM/directory/page-size validation
   and PDB stream 1 header + RSDS matching first (items 1–2), then
   `LocalType` sizes/fields and C11 locals/OMAP as scoped follow-ups.
   Ghidra's `pdb2` (591 Java files) and `microsoft/pdb-rs` are useful
   format references, not code we can link.
2. **Adopt SLEIGH *concepts*, not its compiler or engine** — add
   declarative constructor/table-driven decoding and explicit p-code-like
   staging for a few high-value ISAs in `src/isa/` and `src/decompiler/ir.rs`.
   No JVM/JPype, no bison/ANTLR, no `.sla` corpus needed.
3. **Precompiled `.sla` + Rust interpreter — possible but not worth it now.**
   Requires Ghidra's `sleigh_opt` to precompile specs (external build),
   a Rust `.sla` binary decoder, decision-tree/context interpreter, and
   p-code → `IrExpr/IrStmt` lowering; thousands of lines for capability
   our hand-written decoders already cover on the ISAs we support.
4. **Out of reach without external stacks**: running Ghidra's Java
   `SleighCompile.java`/`SleighLanguage.java` or `pdb2` reader (needs
   JVM/JPype, explicitly absent per `docs/GHIDRA_API.md`), linking
   `libsla.a` (C++ FFI absent), Microsoft's DIA SDK / `microsoft-pdb`
   internal headers (Windows/proprietary), and LLVM/Microsoft symbol
   servers (network + compressed CAB/PD_ decompression).
