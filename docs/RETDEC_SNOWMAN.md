# RetDec and Snowman vs. DecompilationCraft

How the two reference decompilers structure their pipelines, what
DecompilationCraft already mirrors, what is still missing, and the order
to close the gaps.

External layouts were inspected with `gh api repos/<owner>/<repo>/contents/...`
against `avast/retdec` ("RetDec is a retargetable machine-code decompiler
based on LLVM") and `x64dbg/snowman` ("Snowman Decompiler for x64dbg").
Paths below are cited as `<repo>:<path>`. Local paths are in this repo.

Refresh 2026-12-30: RetDec sections (§1–§2, §4–§8) were re-verified against
a shallow sparse clone of `avast/retdec@master` and in-tree local sources
(sibling report `/tmp/opencode/retdec-report.md`; reached 13:36 UTC).
§9 adds the wider landscape (`angr/angr`, `BoomerangDecompiler/boomerang`,
`revng/revng`, plus `fkie-cad/dewolf`, `fay59/fcd`, `uxmal/reko`,
`smartdec/smartdec`, Ghidra skimmed only) surveyed via `gh` the same day,
with angr cloned sparse to `/tmp/opencode/angr-src`. The sibling Snowman
report (`/tmp/opencode/snowman-report.md`, arrived 14:03 UTC after the
20-minute poll deadline) was then read in full and §3/§8 refreshed from it
(`x64dbg/snowman` snapshot `8eca8f6` cloned to `/tmp/opencode/snowman-src`;
provenance corrected in §3 — SmartDec lineage, GPL-3.0, ideas only).
§10 is the consolidated ranked adoption roadmap merging §6, the RetDec
report's ranked list, the Snowman report's ranked list, and §9.

## 1. The three pipelines at a glance

```
RetDec (avast/retdec):
  fileformat [+ cpdetect] -> capstone2llvmir -> bin2llvmir (analyses + optimizations
    + 2x stock-LLVM rounds) -> llvmir2hll (CFG + analyses + optimizers + C writer)
    -> output file        [llvmir-emul is an opt-in standalone library, not a stage]

Snowman (x64dbg/snowman snapshot; SmartDec lineage, §3):
  nc/input parsers -> nc/arch disassembly (x86: uDis86; ARM: Capstone)
    -> nc/core/irgen (sized-Term DSL + jump-target resolution)
    -> nc/core analyses, two rounds (dflow+hooks -> signatures -> re-dflow,
       liveness, vars, cflow regions, types) -> ir/cgen -> likec AST
    -> GUI / nocode CLI / x64dbg module / IDA plugin. No SSA anywhere.

DecompilationCraft (this repo):
  src/formats/ (BinaryFormat) -> src/isa/ sweep -> src/decompiler/pattern.rs
    -> src/decompiler/ir.rs (crate::ir, via #[path] in src/lib.rs:30)
    -> src/decompiler/{cfg,ssa,types,passes,semantics}.rs -> src/decompiler/frontends/
```

| Stage | RetDec | Snowman | DecompilationCraft |
|---|---|---|---|
| File format | `fileformat` lib: `include/retdec/fileformat/file_format/{elf,pe,macho,coff,raw_data,intel_hex}` + `format_factory` | `src/nc/input/{elf,pe,mach-o,le}` behind `src/nc/core/input/Parser*` | `src/formats/mod.rs:28` `BinaryFormat` trait + registry; loaders in `src/formats/*.rs` |
| Toolchain/compiler detection | `cpdetect`: slashed-signature similarity + YARA rules + heuristics, each with `DetectionStrength`/`DetectionMethod` (§2.2) | — (arch/platform in `src/nc/core/image/Platform.*`) | Partial: `guess_compiler` substring scan (`src/formats/mod.rs:1179`) + loader `.comment` versions (`src/formats/elf.rs`); LibMatch-style (FLIRT-compatible format) signatures in `src/signatures/libmatch.rs` (optional `proto=`/`decl=`/`header=`/`lang=`/`conv=` fields, built-in prototype catalogue + call-site prototype recovery in `src/signatures/prototypes.rs`, x86 conventions and ABI-table non-x86 integer registers) |
| Disassembly / lifting | `capstone2llvmir`: per-arch dirs `include/retdec/capstone2llvmir/{x86,arm,arm64,mips,powerpc}` over Capstone | `src/nc/core/arch/{Disassembler,Architecture,ArchitectureRepository,Capstone.h}` + `src/nc/arch/{x86,arm}` — **x86 disassembly is uDis86** (`arch/x86/X86Disassembler.cpp:36-56`), Capstone only for ARM (`arch/arm/ArmDisassembler.cpp:15-37`); `src/nc/core/irgen/{IRGenerator,Expressions.h}` sized-Term DSL | `src/isa/mod.rs` `Isa` trait; subset decoders in `src/isa/*.rs` (`sweep()` per ISA), all 105 registered ISAs have subset decoders (0 `(stub)` labels; out-of-subset encodings may still fall back to `.inst` words); x86 path lifts to text first (deepest gap, §3/§10) |
| Whole-program pre-optimisation | `bin2llvmir` analyses + 29 catalogue entries under `optimizations/` (see §2, §8.1) | n/a (per-function from the start) | None: `src/decompiler/pattern.rs` lifts one function at a time |
| Emulation | `llvmir-emul` (`src/llvmir-emul/llvmir_emul.cpp`, `GenericValue` interpreter) is a standalone library **not in the default pass list** (§2.5) | None | None as an analysis; execution exists only in the debugger (`src/debuggers/` — Linux ptrace, Windows Debug API, macOS Mach, QEMU gdbstub) |
| Decompiler core | `llvmir2hll`: `llvm/` converter -> BIR `ir/` (~70 node types) -> `analysis/` + `optimizer/optimizers/` (31 + `simplify_arithm_expr/`) -> single C writer | `src/nc/core/ir/` (`CFG`, `Dominators`, `dflow/`, `liveness/`, `vars/`, `types/`, `calling/`, `cflow/`) -> `likec/` AST -> `ir/cgen/` | `src/decompiler/ir.rs` (typed/tree layer over string fallback) + `cfg.rs`/`ssa.rs`/`types.rs`/`passes.rs`/`semantics.rs` -> frontends render text |
| Library types / semantics | LTI JSON DBs `support/types/*.json` (42k+ prototypes) + compiled `llvmir2hll/semantics/` param-name/header tables (§2.4) | — | `src/signatures/libmatch.rs` + `prototypes.rs` + `signatures/flirt.siglist`: 20 built-in patterns / 9 names + 15 `BUILTIN_PROTOTYPES`; `.siglist` carries `proto=`/`decl=`/`header=`/`lang=`/`conv=`; call-site prototype recovery (x86 `Ms64`/`SysV64`/i386 conventions + ABI-table rules for ARM/AArch64/MIPS/PPC/RISC-V integer args); no LTI-sized prototype DB or STL layout models |
| Output | Exactly one registered writer, `"c"` (`hll/hll_writers/c_hll_writer.cpp:111`; `TargetHLL="c"`) behind `hll_writer_factory.h` | `src/nc/core/ir/cgen/CodeGenerator.*` printing the `likec` AST; GUI in `src/nc/gui/` | 19 backends over shared IR/text (`src/decompiler/frontends/*.rs`: 17 files + hexrays/ghidra in `src/decompiler/mod.rs` `all()`) — ahead in count, partial in structure |
| Shell(s) | `src/retdec/retdec.cpp decompile()` builds the pass manager from `share/retdec/decompiler-config.json`; CLI in `src/retdec-decompiler/retdec-decompiler.cpp`, plus `retdectool/`, `fileinfo/` | `src/snowman/main.cpp` (standalone Qt app), `src/x64dbg-module/`, `src/ida-plugin/` — all thin shells over `src/nc/` | egui GUI `src/gui/app.rs` + headless CLI in `src/main.rs`; library crate is display-free |

## 2. RetDec in detail (`avast/retdec`)

RetDec is a *pipeline of separate libraries/tools*, each under
`src/<tool>/` with headers mirrored under `include/retdec/<tool>/`:

1. **Parse** — `fileformat` (`src/fileformat/file_format/`,
   `include/retdec/fileformat/{fileformat.h,format_factory.h,file_format/{elf,pe,macho,coff,raw_data,intel_hex}}}`),
   wrapped by the `loader` lib as `Image`: ELF/PE/Mach-O/COFF/raw/Intel HEX
   (+ AR), with rich side tables under `include/retdec/fileformat/types/`
   (imports, exports, relocations, `.NET` headers, PDB info, TLS, rich
   header, resources, strings).
2. **Detect compiler/ABI** — `cpdetect` is *three* merged detectors, not
   signatures alone (`src/cpdetect/{cpdetect,search,signature,cptypes}.cpp`,
   `heuristics/{heuristics,elf_,pe_,macho_heuristics}.cpp`): (a) slashed-
   signature similarity search (`Search::findUnslashedSignature`, nibble-
   agreement scoring), (b) YARA rules (`YaraDetector`, `support/yara_patterns/`),
   (c) heuristics over sections/`.comment`/DWARF producer/imports. Results
   carry `DetectionStrength::{LOW,MEDIUM,HIGH,SURE}` and feed e.g. the ABI
   default CC and idiom-set selection — although `provider_init.cpp:269`
   carries a `TODO: we could probably be using cpdetect results`.
3. **Lift to LLVM IR** — `capstone2llvmir` (`src/capstone2llvmir/`, per-arch
   `x86/ arm/ arm64/ mips/ powerpc/`) driven whole-program by the `decoder`
   pass: registers/stack become globals/allocas, asm is retained in parallel
   (`asm_instruction` provider) so later passes can drop/replace it.
   Providers (`src/bin2llvmir/providers/{config,fileimage,abi,calling_convention,demangler,names,debugformat,lti,asm_instruction}`) are
   module-global-attached singletons installed by `provider_init`.
   `retdec-config` is **not** a compiler/libc database: `Config`
   (`include/retdec/config/config.h`) is per-binary JSON state
   (`parameters, tools, languages, functions, globals, structures, vtables, classes, patterns, …`).
4. **Library types (LTI) + demangling** — `providers/lti.cpp` loads
   `support/types/{cstdlib,linux,windows,windrivers,arm}.json`
   (measured windows 23,655 / linux 2,704 / cstdlib 1,515 / windrivers
   15,219 / arm 39 functions; format-gated), giving known libc/WinAPI
   prototypes before inference. `providers/demangler.cpp` turns mangled
   names into real Ctype prototypes for `param_return`/`simple_types`,
   not just display strings.
5. **Pre-decompiler passes on LLVM IR** — the ground-truth order is the
   `llvmPasses` list in `share/retdec/decompiler-config.json` (29 dirs
   under `src/bin2llvmir/optimizations/`, §8.1, plus analyses under
   `analyses/`: `reaching_definitions`, `symbolic_tree`, `ctor_dtor`, …):
   provider-init → decoder → … → `stack` (RDA → stack variables from
   `[rsp/rbp±off]`) → `param_return` (RDA → collector → filter → propagate
   through wrappers → rewrite prototypes, whole-program) → `simple_types`
   (equivalence-set equations, **not a lattice**; priority
   `PRIORITY_LTI < PRIORITY_DEBUG`) → `idioms` (~67 ordered exchangers,
   complex/multi-BB first, selected by compiler×arch from `Config.tools`;
   incl. magic-constant div/mod) / `idioms_libgcc` → `register_localization`
   → **two rounds of stock LLVM** (`mem2reg/instcombine/simplifycfg/loop-*/gvn/sccp/dse/adce`)
   → `phi_remover` (phis *removed* before BIR because BIR re-derives
   variables) → writers `writer_{bc,ll,dsm,config}`. Correction:
   `types_propagator` exists in-tree but is **not** in the config pass list.
6. **Emulate (opt-in library only)** — `llvmir-emul`
   (`src/llvmir-emul/llvmir_emul.cpp`) is a standalone `GenericValue`
   LLVM-IR interpreter used by **no pass in the default chain**
   (`src/retdec/retdec.cpp:463ff` builds the manager purely from
   `config.parameters.llvmPasses`). Earlier drafts of this doc presented
   it as a pipeline stage; it is not one.
7. **LLVM IR -> HLL (BIR)** — `llvmir2hll` (`src/llvmir2hll/`):
   `runOnModule` phases convert LLVM→BIR (`llvm/llvmir2bir_converter*`,
   own IR `include/retdec/llvmir2hll/ir/*.h`, ~70 node types incl.
   `if/for/while/ufor/switch/ternary`, `cast_expr{ext,trunc,fp_to_int,…}`)
   → remove library funcs / CFG-unreachable code → fix signedness →
   convert intrinsics (`llvm.memcpy.*→memcpy`,
   `llvm/llvm_intrinsic_converter.cpp:120-130`) → alias analysis →
   optimizers → rename vars → symbolic constants → validate → patterns → write.
   - `graphs/{cfg,cg}/`: CFG (recursive/non-recursive builders, traversals)
     built from BIR — structure itself is formed during conversion
     (`structure_converter`), the CFG then serves analyses/optimizers;
   - `analysis/`: `def_use`, `use_def`, `value`, `alias`, `expr_types`
     (**signed/unsigned voting** from SExt/ZExt & FP-conversion tags, not a
     lattice), `goto_target`, `break_in_if`, `null_pointer`,
     `indirect_func_ref`, `no_init_var_def`, `special_fp`;
   - `optimizer/optimizers/`: **31 `.cpp` + `simplify_arithm_expr/`**,
     ordered by `optimizer_manager.cpp` (`EmptyStmt, GotoStmt,
     RemoveUselessCasts, … DeadCode, DerefToArrayIndex, IfToSwitch, CCast`),
     each toggleable via `backendEnabledOpts/DisabledOpts`;
   - `semantics/` + `obtainer/call_info_obtainers/`: libc/WinAPI param
     names/types/result-var names (`memcpy→dest_mem`) and `#include` headers;
   - `var_renamer/` + `var_name_gen/`: `readable` (default), `hungarian`,
     `address`, `word/fruit/num` renamers/generators;
   - `pattern/`: **API-call pattern finders only**, opt-in (`--find-patterns`);
     memcpy/strlen idioms come from LLVM `loop-idiom` + intrinsic renaming,
     not from this directory;
   - `hll/hll_writers/`: **exactly one registered writer, `"c"`**
     (`c_hll_writer.cpp:111 REGISTER_AT_FACTORY("c",…)`;
     `TargetHLL="c"`, `llvmir2hll.cpp:23`). No C++/Python writers exist in
     current master despite `README.md:34` advertising "C and a Python-like
     language" — earlier drafts of this doc (and §5.7 below) were wrong here.
8. **Orchestration** — `src/retdec/retdec.cpp decompile()` builds one
   legacy `PassManager` from `share/retdec/decompiler-config.json`
   `llvmPasses` (stock `TargetLibraryInfo` libcall simplification disabled);
   `src/retdec-decompiler/retdec-decompiler.cpp` is the CLI front end.

Key property: *every stage is a separate, individually testable library*,
and the decompiler proper (`llvmir2hll`) never sees machine code — only
already-cleaned LLVM IR.

## 3. Snowman in detail (`x64dbg/snowman`) — refreshed 2026-12-30

> **Corrected provenance (Snowman report §0):** cite as *Snowman
> (SmartDec lineage: `smartdec/smartdec` → `yegord/snowman` →
> `x64dbg/snowman` snapshot @2020-01-13, HEAD `8eca8f6`)*. `x64dbg/snowman`
> is a fork-of-fork and the last tree with the full generation
> (`yegord/snowman` HEAD is now an empty tombstone), pushed 2020-01-13,
> 352★, "LOOKING FOR MAINTAINER". GPL-3.0-or-later: **ideas only, no code
> copying** (§10 follows this). Earlier drafts implied x64dbg origin and
> cited `serhack/snowman` — both fixed here. Corrections below also fix:
> x86 disassembly is uDis86 (not Capstone), liveness is *not* classic
> live ranges, `likec` has **no `For` node**, `misc/PatternRecognition`
> is *not* memcpy idioms, and Snowman has **no SSA** (ours is ahead there).

Snowman is the opposite shape: *one decompiler core* (`src/nc/`) with
thin shells (`src/snowman/main.cpp`, `src/nocode/main.cpp`,
`src/x64dbg-module/`, `src/ida-plugin/`). Analyses communicate only
through a blackboard `core/Context` (`Context.h:83-97`: `image_,
instructions_, program_, functions_, conventions_, hooks_, signatures_,
dataflows_, variables_, graphs_, livenesses_, types_, tree_` as
`unique_ptr`s; per-function maps keyed by `Function*`). `Driver`
(`core/Driver.*`) runs `parse()` (first `canParse` parser wins) →
`disassemble()` (code sections only) → `MasterAnalyzer::decompile()`,
whose exact order (`MasterAnalyzer.cpp:225-272`) is **two-round**:
createProgram → createFunctions → createHooks →
detectCallingConventions → **dataflow round 1** → liveness →
reconstructSignatures → **dataflow round 2** (IR now hook-instrumented:
`Hooks::instrument` inserts `Callback`/`Touch` argument-snapshot /
caller-cleanup-kill / return-define statements) → reconstructVariables →
structuralAnalysis → liveness again → reconstructTypes → generateTree.
Variables/Signatures/Types are program-global maps: `TypeAnalyzer`
unions a callee's argument types across *every* call site.

1. **Parse** — exactly four parsers registered
   (`core/input/ParserRepository.cpp:45-48`): `input/{elf,mach-o,pe,le}/`
   behind stateless templated `core/input/Parser.h`. Result
   `core/image/Image` = `Platform` (arch + OS enum; OS drives the
   microsoft64 default, §3.3) + sections/symbols/relocations — no
   imports/PDB/TLS side tables (contrast RetDec §2.1).
2. **Disassemble + lift** — arch descriptors
   (`core/arch/Architecture.h`, repository of 5: ARM LE/BE, x86
   8086/i386/x86-64) own disassembler + instruction-analyzer factories.
   **x86 uses uDis86** (`arch/x86/X86Disassembler.cpp:36-56`); **ARM uses
   Capstone** via `core/arch/Capstone.h`/`CapstoneInstruction.h`.
   Disassembly is a linear sweep of code sections (no recursive descent).
   Lifting is a typed DSL, not text: `core/irgen/Expressions.h` (40KB
   header-only, operator overloading, compile-time signedness
   metafunctions e.g. `signed_(SHR)→SAR`) feeds `ExpressionFactory` into
   sized IR terms; per-arch analyzers (`X86InstructionAnalyzer.cpp`,
   1523 lines) build `base+index*scale+offset` trees, partial-register
   views, implicit mul/div sequences. `IRGenerator::generate()` then
   resolves jump targets with a per-block mini-dflow
   (`computeJumpTargets`, `IRGenerator.cpp:110-190`), recovering jump
   tables via `recognizeArrayAccess`, and `X86MasterAnalyzer` patches
   x86-64 implicit zero-extension (`reg32` writes insert `reg[32..64]=0`).
   Unknown instructions become `InlineAssembly`, never a crash.
3. **IR** (`core/ir/`): every `Term` carries a **bit size** + explicit
   `SIGN_EXTEND/ZERO_EXTEND/TRUNCATE` nodes (never implicit casts);
   18 binary ops with signed/unsigned div/rem/cmp split. Locations are
   `(Domain, BitAddr, BitSize)` triples (`MemoryLocation.h`,
   domains `MEMORY/STACK/registers/USER`) with overlap/cover/merge —
   registers, stack slots and globals are one abstraction; sub-registers
   are shifted/resized views. Statements (`ASSIGNMENT` same-size,
   `JUMP` = optional condition + tri-state `JumpTarget`
   {address-term | basic-block | jump-table}, `CALL`, `HALT`, `TOUCH`,
   `CALLBACK`, …) back-link source instruction + owning block.
   `FunctionsGenerator` discovers functions by DFS from called
   addresses, predecessor-free blocks, then leftover SCCs, *cloning*
   blocks per function. **No SSA**: joins are multiple reaching
   definitions (`dflow`) unioned by `vars` — see §8.
4. **Core analyses** — `src/nc/core/MasterAnalyzer.*` orchestrates
   `src/nc/core/ir/`:
   - `CFG.*` + `Dominators.*` (classic iterative bitsets; used by `cgen`,
     **not** by `cflow`, which uses its own DFS tree);
   - `dflow/`: `DataflowAnalyzer` fixpoint over a known-bits lattice
     (`AbstractValue`: known-zero/known-one masks, bitwise constant
     propagation — strictly stronger than our block-local `const_fold`)
     + `Value` flags (`isStackOffset`, `isProduct`, `isReturnAddress`)
     + overlap-kill `ReachingDefinitions` chunks + `Uses`;
   - `liveness/LivenessAnalyzer.*`: **not classic liveness** — a live
     *Term set* by backward reachability from roots (stores to
     global/unknown, branch conditions, call/return hook terms), with
     no live ranges/interference; doubles as DCE (dead terms never emit);
   - `vars/VariableAnalyzer.*` (151 lines): def-use **union-find** —
     union each read term with every overlapping reaching definition;
     globals by overlap sweep. No liveness/interference input;
   - `types/TypeAnalyzer.*`: disjoint-set trait union (`size, integer/
     float/pointer+pointee, signed/unsigned, factor_=gcd(increments)`,
     struct `offsets_` under enabled `NC_STRUCT_RECOVERY`) with a
     per-operator fixpoint table (deref→pointee, SAR→signed, SHR→
     unsigned, comparisons union operands, stackOffset→pointer, …;
     heuristic `const ≥4096` pointer rule — see §10 before copying);
     struct declarations materialise in cgen from offset maps. Floats
     are never inferred from operations;
   - `calling/`: `Convention` objects (GP/FP/stack argument *groups*,
     return locations, callee-cleanup, entry statements),
     `Hooks` instrumentation, and `SignatureAnalyzer` computing
     prototypes as the **intersection** over all call sites + entry
     reads (with `StackOffsetFixer` for pushed args). 64-bit convention
     choice is OS-default only (amd64 vs microsoft64) — no usage scoring;
   - `cflow/`: `GraphBuilder` → region graph; `StructureAnalyzer`
     fixpoint-reduces in priority order (compound-condition → cyclic/
     loop → block → conditional → switch-or-hopeless), restarting after
     each success. Switch recovery is **jump-table only** — no
     compare-chain recovery (ours is ahead there, §8). Leftovers stay
     `UNKNOWN` and print as `Goto` — structuring never fails;
   - `misc/PatternRecognition.*` (171 lines): **only**
     `recognizeArrayAccess` + `recognizeBoundsCheck`, for jump-table/
     switch recovery. No memcpy/memset/strlen idioms exist in Snowman.
5. **Code generation** — `src/nc/core/likec/` (75 files) is a typed C
   AST (`Block/Break/Continue/DoWhile/If/While/Switch/CaseLabel/Goto/…`
   statements — **no `For`**; expressions incl. `LOGICAL_AND/OR`;
   types incl. populated `StructType`, `FunctionPointerType`) printed
   once by `TreePrinter`. `ir/cgen/DefinitionGenerator.cpp` (1368
   lines) is the engine: region-pattern dispatch with
   `(nextBB, breakBB, continueBB)` parameters (`makeJump` decides
   fallthrough/break/continue/return/goto by target identity), hook-term
   call arguments, and **codegen-time substitution** (single-def +
   dominated + movable + single-use → substitute source at uses instead
   of emitting). `likec/Simplifier.*` (716 lines) runs once on the whole
   typed tree (`Tree::rewriteRoot`): type-aware folding/cast insertion,
   boolean De Morgan, constant-condition elimination.
6. **Shells** — `src/nc/gui/` is *in the library* (72 files); shells are
   `snowman` (49-line Qt main), **`nocode` CLI** (missed by earlier
   drafts: `--print-{sections,symbols,instructions,cfg,ir,regions,cxx}`),
   IDA plugin (synthetic `Image` over `IdaByteSource` views + IDA
   demangler; re-derives everything from bytes, consumes no IDA CFG),
   and x64dbg module — all funnelling through `Driver`+`TreePrinter`.

Key property: *analyses are separate passes over a persistent sized-Term
IR with location-keyed facts*, and structuring is graph rewriting
(`cflow/` regions) before any text exists. Pass *names* without that IR
buy little (§7) — adopting Snowman means adopting his consumers
(vars/types/liveness) over our SSA+locations, not his no-SSA core (§10).

## 4. What DecompilationCraft already mirrors

| # | Mirrored idea | RetDec/Snowman source | Ours |
|---|---|---|---|
| 1 | Format parsing isolated behind a registry/factory | RetDec `fileformat` + `format_factory.h`; Snowman `core/input/ParserRepository` | `src/formats/mod.rs:28` `BinaryFormat` + registry (`elf/pe/macho/coff/aout/ne/lx/com/dotnet/java/vb/raw/upx/ida_db/ghidra_db.rs`) |
| 2 | Per-ISA lifting isolated from the decompiler | RetDec `capstone2llvmir/{x86,arm,arm64,mips,powerpc}`; Snowman `nc/arch/*` + `irgen/` | `src/isa/mod.rs:28` `Isa` trait, `src/isa/*.rs` subset decoders with `sweep()` |
| 3 | One shared IR, many output writers | RetDec BIR `ir/` + single `"c"` writer behind `hll_writer_factory.h`; Snowman `likec/` AST + `cgen/` | `src/decompiler/ir.rs` (crate `ir::`, `IrValue`/`IrStmt`/`Phi`/`IrType` + typed/tree layer) rendered by 19 backends in `src/decompiler/frontends/*.rs` + `mod.rs all()` behind `DecompilerBackend` — **ahead of RetDec in writer count**, partial in structure (text restyling vs node-typed BIR) |
| 4 | Core/UI separation (library testable headless) | Snowman `src/nc/` vs `src/snowman|src/x64dbg-module|src/ida-plugin`; RetDec libs (`src/retdec/`) vs CLI (`src/retdec-decompiler/`) | Library crate vs egui shell `src/gui/app.rs` (documented rule 3, `docs/ARCHITECTURE.md`); `--dump-pseudocode`/`--export-decompiled` headless modes in `src/main.rs` |
| 5 | Symbols/demangling as a side input, not part of lifting | RetDec `fileformat/types/pdb_info`, `providers/demangler` (-> Ctype prototypes); Snowman `core/mangling/` | `src/symbols/{dwarf,pdb,demangle,stabs}` feeding names into the lifter (display demangling only; no demangle->prototype feeding yet, §10) |
| 6 | Signature/library-function identification | RetDec `cpdetect` (3 detectors) + LTI prototype DBs + `semantics/` tables; Snowman: *none* — `misc/PatternRecognition` is only array-access/bounds-check for switch recovery (§3.4), and our `semantics.rs` idioms exceed Snowman here | `src/signatures/libmatch.rs` (+ `prototypes.rs`, SigClient/SigServer): renames `sub_*`, sets `library` on any match, applies `.siglist` prototype/header/`lang`/`conv` metadata (`proto=`/`decl=`/`header=`/`lang=`/`conv=`; 20-pattern/9-name built-in + 15 `BUILTIN_PROTOTYPES`) and call-site prototype recovery (x86 conventions + `abi.rs` tables for non-x86 integer args); partial LTI, still no large external DB or STL layouts |
| 7 | Real SSA over a CFG exists | RetDec: LLVM SSA native, phis later *removed* for BIR; Snowman: `dflow/ReachingDefinitions` + `Dominators` (neither is textual SSA) | `src/decompiler/ssa.rs construct_ssa` — Cytron iterated-dominance-frontier phi placement (`place_phis`), liveness-pruned, phi/copy coalescing. **Corrected 2026-12-30:** earlier drafts called this a linear placeholder versioner; that described the old `--ssa` dump, not current `ssa.rs`. Caveat: SSA is a parallel path (`decompile_ssa_ir`/`--ssa`); the main pattern-text path does not consume it (§10 prerequisite) |
| 8 | Demo/hand-tuned output path separate from the real lifter | — | `src/sample.rs` curated database; `decompile_ir` short-circuits demo/JVM/CIL (`src/decompiler/mod.rs:26-33`) |

In short: the *seams* match both projects (formats / ISA / IR / writers /
shells). What does not match yet is everything that happens *between*
the IR and the writers in §2–§3.

## 5. What is missing

Ordered by how much output quality each gap costs today.

> **Verified status correction (2026-12-30, RetDec report §0.7/§2):**
> the §5.1–§5.5 headings below predate work that has since landed and are
> retained only as gap *rationale*. Verified present now: CFG +
> dominators + loops **wired into rendering** (`cfg.rs:76 build_cfg`,
> `:254 dominators`; `ir.rs:524ff render_function_structured`, `:583
> plan_loops`, `:1071 plan_switch`); real SSA (`ssa.rs:2029 construct_ssa`,
> Cytron phis, coalescing); usage-based types (`types.rs:61 infer_types`,
> `:195 infer_signature`, `:422 infer_call_sites`, wired at `mod.rs:98`);
> passes beyond fold+DCE (`passes.rs` copy-prop `:204`, expr-prop `:279`,
> simplify-algebra `:776`, fixpoint `:1187`); idioms (`semantics.rs:45
> recognize_idioms`). The still-true core limitation: passes are
> **block-local** (`passes.rs:1-7`: "No facts are propagated across
> basic-block boundaries"), SSA is a parallel path the main pseudocode
> path does not consume, and there is no `vars.rs` variable-recovery pass.
> §8 is the current per-pass map as amended 2026-12-30; §10 ranks what
> remains. Text under each §5.x heading describes the *original* gap.

### 5.1 CFG reconstruction and structuring beyond `goto` — missing

- Ours: `src/decompiler/pattern.rs:1-9` is explicit — *"no SSA, no
  microcode, loops stay `goto`s unless they are the simple forward-if
  shape"*. The lifter numbers `LABEL_n` targets, emits
  `if (...) goto LABEL_n;` (`pattern.rs:547,1647-1665`), and only folds
  the forward-jump-over-a-block shape into a structured `if`. `IrBlock`
  exists (`src/decompiler/ir.rs`) but blocks are a rendering unit, not a graph:
  there is no successor/predecessor relation, no dominators, no loop
  headers, no regions.
- RetDec: `llvmir2hll/graphs/cfg/` (`cfg_builder`, traversals, writers)
  plus `analysis/goto_target_analysis.h` and optimizers
  `goto_stmt_optimizer`, `if_structure_optimizer`,
  `while_true_to_*_optimizer`, `break_continue_return_optimizer`,
  `if_to_switch_optimizer` turn CFG shape into `if/for/while/switch`.
- Snowman: `src/nc/core/ir/{CFG,Dominators}` + `cflow/{GraphBuilder,Region,StructureAnalyzer,LoopExplorer}`
  reconstruct structured regions before codegen; `goto` survives only as
  the `likec/Goto` fallback.

### 5.2 Real SSA (CFG + dominators + phi placement) — missing

- Ours: `src/decompiler/ssa.rs:1-5` versions register/variable names
  linearly and keeps a `Phi` *placeholder* (`ssa.rs:107-140`). A second
  definition on a cold path therefore corrupts the name a hot path sees,
  and joins have no phi to read.
- RetDec: LLVM IR is already SSA; `bin2llvmir/optimizations/phi_remover`
  exists precisely because phi handling matters downstream.
- Snowman: no textual SSA either, but `dflow/ReachingDefinitions` +
  `Dominators` give the same join information the `vars/` pass consumes.

### 5.3 Register allocation / liveness / variable recovery — missing

- Ours: locals are whatever the pattern lifter guessed while walking
  linearly (`Slot`/`reg_vars` maps, `pattern.rs:29-37,86-91`): register
  names are canonicalised (`canonical_reg`) and stack slots get `vN`
  names, but nothing proves a register dead, merges two names for one
  stack slot, splits one register into disjoint live ranges, or computes
  interference. There is no liveness pass anywhere in `src/` (grep:
  no `liveness`, no dominator tree outside the demo frontends).
- RetDec: `bin2llvmir` `register_localization` + `stack` +
  `stack_pointer_ops` promote registers/stack slots to locals;
  `llvmir2hll/analysis/{def_use,use_def}_analysis.h` track uses.
- Snowman: `ir/liveness/LivenessAnalyzer` + `ir/vars/VariableAnalyzer`
  unify registers and memory slots into variables with live ranges;
  `ir/dflow/{Uses,Value}` feed it.

### 5.4 Type recovery — missing (heuristic widths only)

- Ours: widths come from register-name width and the frontend's flavour
  (`__int64`/`_QWORD` vs `undefined8`); `[rbp-Xh]` comments annotate
  slots. There is no type lattice, no pointer/array/struct inference,
  no return-type or argument-type analysis beyond observed-arg heuristics
  (`pattern.rs:92-93` `observed_args`/`arg_pointer`). DWARF/PDB paths
  supply names/ranges and PDB TPI reconstructs aggregate/enum/alias/array
  layouts (`src/symbols/dwarf.rs`, `pdb.rs`), but those `LocalType`s are
  not yet consumed by a type lattice in the lifter.
- RetDec: `bin2llvmir/{simple_types,param_return}` (note: `types_propagator`
  exists in-tree but is **not** in the config pass list) and
  `llvmir2hll/analysis/expr_types_analysis` propagate types before writing
  HLL (casts in `ir/` are first-class: `cast_expr`, `pointer_type`).
  Correction: neither is a lattice — `simple_types` solves equivalence-set
  ptr-to equations and `expr_types_analysis` *votes* signed/unsigned.
  Ironically ours *is* the lattice (`types.rs` `Ty::merge`,
  Pointer>Int64>…>Int8, copy fixpoint); what we lack is the signedness
  axis, ptr-equations, and LTI/debug priors (§10).
- Snowman: `ir/types/TypeAnalyzer` over `vars/`, plus
  `ir/calling/SignatureAnalyzer` for prototypes; the `likec` AST has real
  `StructType`/`FunctionPointerType` nodes.

### 5.5 Optimisation passes — missing as passes

- Ours: the only "optimisation" is incidental simplification inside the
  linear lifter while it prints. There is no pass list, no constant
  folding over the IR, no copy propagation, no dead-code/dead-assignment
  elimination, no loop or branch cleanup — because there is no CFG/IR
  pass pipeline for them to run on (§5.1–5.3 are prerequisites).
- RetDec: two whole pass suites — `bin2llvmir/optimizations/` (29 entries, §8.1) and
  `llvmir2hll/optimizer/optimizers/` (**31 `.cpp` + `simplify_arithm_expr/`**,
  manager-ordered, incl. `dead_code_optimizer`, `copy_propagation_optimizer`,
  `simplify_arithm_expr_optimizer`, `remove_useless_casts_optimizer`,
  `self_assign_optimizer`, `deref_to_array_index_optimizer`,
  `empty_array_to_string_optimizer`, `c_array_arg_optimizer`).
- Snowman: `likec/Simplifier` (716 lines, typed-AST, run once) is real;
  `misc/PatternRecognition` is *not* an optimiser (array/bounds only,
  §3.4). Snowman's optimiser-equivalents are root-seeded liveness-as-DCE
  and cgen-time substitution (§3.4–3.5) — factored analyses where we have
  block-local name passes.

### 5.6 Emulation as an analysis — missing (debugger is not emulation)

- Ours: `src/debuggers/debugger_linux.rs` (ptrace on a real child) and
  `src/debuggers/debugger_gdb.rs` (QEMU gdbstub) *execute the real binary*; UPX
  unpacking is native (`src/unpackers/upx.rs` NRV2B/D/E + LZMA, with
  external `upx -d` fallback).
  Nothing executes the IR abstractly to resolve constants, indirect
  targets, or unpacker stubs.
- RetDec: `llvmir-emul` *can* emulate lifted LLVM IR in-process
  (`src/llvmir-emul/llvmir_emul.cpp`), but it is a standalone opt-in
  library in **no default pipeline** (§2.6) — so this is not a RetDec
  advantage to chase (§10 deprioritises it).
- Snowman: notably has *no* emulation either.

### 5.7 Secondary gaps

- **Compiler/toolchain detection:** RetDec `cpdetect` (signatures +
  heuristics) vs. our format sniffing + LibMatch naming. Knowing the
  compiler would let the lifter pick the right stack/prologue shapes
  instead of the current gcc-`-O0`-only assumption.
- **Whole-program passes:** RetDec `bin2llvmir` runs before per-function
  decompilation (main detection, unreachable functions, syscalls,
  idioms). Ours is strictly per-function; cross-function facts (called
  conventions, signature propagation) do not exist yet.
- **Writer width (corrected):** RetDec has exactly **one** registered
  writer (`"c"`, §2.7); we have 11 frontends. We are ahead in count and
  partial only in structure (text restyling over shared IR/text vs
  node-typed BIR→writer with bracket/compound-op strategies). This
  remains the *least* important gap: writers are cheap once the IR
  carries structure.

## 6. Prioritised roadmap (original; superseded by §10)

> Retained as the pre-2026-12-30 plan. Several P0/P1 items have since
> landed in basic form (see §5 status correction); §10 is the current
> ranked adoption roadmap and should be read instead for sequencing.

Each step lands behind the existing `IR -> SSA -> frontend` seams
(`docs/ARCHITECTURE.md` rules 1–3); none changes a loader or a frontend.

| P | Item | Borrow from | Lands in | Why this order |
|---|---|---|---|---|
| P0 | **CFG + dominators** for `IrFunction`: split `IrBlock`s at leaders, build succ/pred, compute dominators/immediate dominators and loop headers; make `pattern.rs` emit blocks into this CFG instead of flat `LABEL_n` lines | Snowman `ir/{CFG,Dominators}`; RetDec `llvmir2hll/graphs/cfg/cfg_builder` | new `src/decompiler/cfg.rs`, called from `pattern::lift_ir` | Everything below needs joins; today the information is thrown away at print time |
| P0 | **Real SSA**: dominance-frontier phi placement + renaming over the CFG; replace the linear versioner; keep `--ssa` dump as the test oracle | Snowman `dflow/ReachingDefinitions` (semantics); Hex-Rays-style SSA | rewrite of `src/decompiler/ssa.rs` over `cfg.rs` | Fixes wrong-version bugs on every non-linear function; unblocks §5.3–5.5 |
| P1 | **Liveness + variable recovery**: backward liveness on SSA, then coalesce SSA names into locals (register live ranges + stack-slot merging), replacing ad-hoc `Slot`/`reg_vars` guessing | Snowman `ir/liveness` + `ir/vars/VariableAnalyzer`; RetDec `register_localization`, `stack` | new `src/decompiler/vars.rs` between SSA and frontends | This is what makes pseudocode read as locals instead of a register renaming log |
| P1 | **Structuring**: region analysis on the CFG -> `if/else`, `while`, `do-while`, `switch`, `break/continue`; `goto`+label only for irreducible leftovers | Snowman `ir/cflow/{StructureAnalyzer,LoopExplorer,Region}`; RetDec `goto_stmt_optimizer`/`if_structure_optimizer`/`if_to_switch_optimizer` | extend `src/decompiler/ir.rs` stmt kinds (`If`/`Loop`/`Switch`), render in frontends | The visible payoff of P0; Snowman's `likec` node list is a ready checklist |
| P1 | **Type recovery**: width lattice from operations, pointer/array heuristics from addressing modes, return/arg types from call sites; DWARF/PDB types as hints where present | RetDec `simple_types`/`types_propagator`/`param_return` + `expr_types_analysis`; Snowman `ir/types/TypeAnalyzer` + `ir/calling/SignatureAnalyzer` | new `src/decompiler/types.rs`; `IrValue` grows a type field | Needed before cast insertion/removal (§5.5) can be safe |
| P2 | **Optimisation pass pipeline**: ordered, individually-toggleable passes over SSA/IR — constant fold, copy propagation, dead-code/dead-assign elimination, self-assign removal, branch simplification; expose in `--dump-pseudocode` for diffing | RetDec `llvmir2hll/optimizer/optimizers/*` + `optimizer_manager.h` | new `src/decompiler/passes/` + manager in `src/decompiler/mod.rs` | Only safe once SSA+types exist; each pass is testable against `--ssa` output |
| P2 | **Compiler/ABI detection** lite: recognise prologue/ABI shapes (SysV vs MS x64 args, stack protector, PLT) and feed them to the lifter/types passes as facts | RetDec `cpdetect` (signatures+heuristics) | extend `src/formats/` sniffing into `Database` facts | Cheap, and improves every heuristic above; full `cpdetect` is overkill |
| P3 | **IR emulation**: abstract interpreter over `IrFunction`/SSA for constant propagation through calls, indirect-target resolution, and unpacker-stub evaluation; reuse debugger-independent | RetDec `llvmir-emul` | new `src/decompiler/emul.rs`, opt-in flag | Valuable but self-contained; Snowman proves a decompiler ships fine without it |
| P3 | **Writer polish**: structured writers per backend from the enriched IR (instead of text restyling), matching `likec`/`hll_writers` separation | Snowman `ir/cgen`; RetDec `llvmir2hll/hll/hll_writers` | `src/decompiler/frontends/*.rs` consume structured IR | Last because it only re-renders what P0–P2 produce |

### Non-goals (explicitly deferred)

- A RetDec-style LLVM backend: neither P0–P3 needs LLVM; Snowman's
  `nc/` proves a native IR suffices. LLVM would only be revisited if
  `llvmir-emul`-grade emulation becomes a requirement.
- Whole-program `bin2llvmir`-style pre-passes beyond P2's detection:
  per-function with call-site facts covers the observed cases first.

## 7. Summary

- **Mirrors already:** loader registry, per-ISA lifters, one shared IR
  with many writers, core/shell split, symbols + signature naming as
  side inputs (§4). The seams are the same as both reference projects.
- **Missing, in dependency order (corrected 2026-12-30):** CFG/dominators,
  real SSA, basic structuring, usage-based types and block-local passes
  now exist (§5 status correction, §8). What remains is the substrate
  gap behind them — reaching-definitions/SSA consumed by the main path
  (not block-local), liveness & variable recovery (`vars` pass), LTI
  prototypes, cross-function param/return, signedness/ptr-equations —
  ranked in §10. Emulation is deprioritised: RetDec's `llvmir-emul` is
  not in its default pipeline (§2.6).
- **Closest models for the next steps:** Snowman's `nc/core/ir/` pass
  decomposition (`CFG`, `Dominators`, `dflow`, `liveness`, `vars`,
  `types`, `calling`, `cflow`; §3) for pass shape — with the caveat that
  Snowman's passes are *not* SSA-based and his liveness is not classic
  liveness, so his pass names without his sized-Term/location IR buy little;
  RetDec's `bin2llvmir`/`llvmir2hll` lists (LTI, `param_return`,
  `simple_types`, idioms, optimizer manager) for the adoption catalogue;
  and §9's angr/Boomerang/revng for staged recovery, recursion-group
  signature fixpoint with interference-based coalescing, and type-shrinking.

## 8. Pass-by-pass mapping: Snowman -> DecompilationCraft

Snowman side re-verified 2026-12-30 against the `x64dbg/snowman`
snapshot cloned to `/tmp/opencode/snowman-src` (SmartDec lineage, §3;
the earlier `repos/serhack/snowman` listing was an unrelated fork and is
dropped). Local status was checked in-tree
(`ls`/`grep` this repo; no build run). Status key: **PRESENT** =
equivalent pass exists, **PARTIAL** = logic exists inside another
module or as primitives only, **MISSING** = no equivalent pass.

> **Amendment 2026-12-30 (RetDec report §2 + local re-check):** rows for
> CFG, Dominators, types, calling, cflow and optimisation below were
> stale (they described the tree before `cfg/ssa/types/passes` landed and
> before CFG was wired into rendering) and are corrected inline. Local
> paths `src/ir.rs` in the original rows mean `src/decompiler/ir.rs`
> (crate `ir::` via `#[path]` in `src/lib.rs:30`). Snowman-side behaviour
> refreshed from the sibling report (§3): dflow/liveness/vars/cflow rows
> corrected (known-bits dflow; root-seeded liveness, not live ranges;
> union-find vars with no interference input; jump-table-only switches —
> our compare-chain `plan_switch` is ahead, our jump-table render is a
> stub).

| Snowman pass (`x64dbg/snowman:...`) | Ours | Status |
|---|---|---|
| `src/nc/core/irgen/{IRGenerator,InstructionAnalyzer}.{h,cpp}` (+ `src/nc/core/arch/{Disassembler,Architecture,Instruction}`) | `src/isa/*.rs` sweep/decoders -> `src/decompiler/pattern.rs:54` `lift_ir` / `:64` `lift` (`Lifter` for x86; `:1555` `generic_lift` for other ISAs), converted to the shared IR by `IrFunction::from_pseudo` (`src/decompiler/ir.rs`, called `pattern.rs:62`) | PARTIAL — lifter exists, but no separate `IRGenerator`/`InstructionAnalyzer` split; `generic_lift` and the x86 `Lifter` emit pseudocode lines first; typed-tree migration is partial (plain assigns convert, rest stays `Raw`) |
| `src/nc/core/ir/{CFG,BasicBlock,Jump,JumpTarget}.{h,cpp}` | `src/decompiler/cfg.rs:76` `build_cfg` (`Cfg`/`CfgBlock`): splits `IrFunction` at labels/IR-block boundaries and after `Branch`/`Return`, wires `succs`/`preds`; **wired into rendering** — `src/decompiler/ir.rs:14` imports it, `:524 render_function` → `:559 render_function_structured` builds the CFG (switch `:1071 plan_switch`, loops `:583 plan_loops`) | PRESENT — drives structured rendering, not only tests (amended 2026-12-30) |
| `src/nc/core/ir/Dominators.{h,cpp}` | `src/decompiler/cfg.rs:254` `dominators` (Cooper et al., entry `Some(0)`), `:345` `back_edges`, `:360` `find_loops`/`LoopInfo`; plus the SSA-internal copy `src/decompiler/ssa.rs compute_dominators` used for phi placement | PRESENT (duplicated) — CFG dominators now feed rendering; SSA still uses its own implementation |
| `src/nc/core/ir/dflow/{DataflowAnalyzer,ReachingDefinitions,Uses,Value,AbstractValue,Dataflow}.{h,cpp}` | No standalone `dflow` module (Snowman: known-zero/known-one mask lattice + `Value` flags `stackOffset/product/returnAddress` + overlap-kill reaching-def chunks over `(domain,addr,size)` locations). Ours: SSA renaming is a reaching-def computation (`ssa.rs construct_ssa`) but off the main path; `passes.rs const_fold` is block-local i64 knowns; use collectors in `passes.rs` | MISSING as a pass — no known-bits lattice, no location-keyed reaching-def sets, no stackOffset/product flags. Ours is ahead only in having real phi/SSA (Snowman has none) |
| `src/nc/core/ir/liveness/{LivenessAnalyzer,Liveness}.{h,cpp}` | Snowman: **root-seeded backward reachability over reaching defs** (live Term set; no live-in/out, ranges, or interference; dead terms never emit = DCE). Ours: `ssa.rs compute_live_in` (phi pruning only) + name-level backward set in `passes.rs dead_assign_elim` (block-local) | PARTIAL — ours is classic-ish + local and weaker; adopt Snowman's root-seeded form over SSA/RDA (§10), not live-range terminology |
| `src/nc/core/ir/vars/{VariableAnalyzer,Variable,Variables}.{h,cpp}` | Snowman (151 lines): def-use **union-find** over location-keyed terms (union read with every overlapping reaching def; globals by overlap sweep; no liveness input, no splitting). Ours: no `vars.rs`; `pattern.rs Slot`/`reg_vars` heuristics + SSA-name coalescing (`coalesce_copies/coalesce_phis`, side dump only) | MISSING as a pass — implement Snowman's rule over #0 locations/RDA (§10); note Snowman merges disjoint ranges of one register (accepted imprecision) |
| `src/nc/core/ir/types/{TypeAnalyzer,Type,Types}.{h,cpp}` | `src/decompiler/types.rs` (present, wired at `src/decompiler/mod.rs:98`): `:61 infer_types` name-based lattice (`enum Ty`, `merge` Pointer>Int64>Int32>Int16>Int8, copy-fixpoint, ≤20 iters), `:195 infer_signature` (SysV regs, FP regs, sret hidden pointer, variadic families), `:422 infer_call_sites`; `src/decompiler/type_recovery.rs` (signedness voting, value-range shrinking, struct-offset recovery); `IrType` enum in `src/decompiler/ir.rs` | PARTIAL (amended) — usage-based lattice, signature recovery and heuristic signedness/range/struct-offset evidence exist; no ptr-equations, no LTI/debug priors, no general struct/array inference |
| `src/nc/core/ir/calling/{SignatureAnalyzer,Convention,Conventions,Hooks,CallHook,EntryHook,ReturnHook,FunctionSignature,CallSignature}.{h,cpp}` | Partial caller-side recovery in `types.rs` (`infer_signature`/`infer_call_sites`, SysV-centric per function) + lifter heuristics (`ARG_REGS` `pattern.rs:18`, `generic_arg_regs` `pattern.rs:3528`, `observed_args`); format-level `guess_calling_convention` string (`src/formats/mod.rs:1825`); call-site prototype recovery in `src/signatures/prototypes.rs` (`conv_for_db`/`abi_for`/`apply`, x86 Ms64/SysV64/i386 conventions plus ABI-table non-x86 integer registers) + built-in catalogue in `libmatch`. Still no Watcom/Borland convention classes, `fp_arg_regs`/sret/stack-arg handling, varargs/struct-return, or two-round propagation | PARTIAL (amended) — per-function + caller→callee prototype pass exist; full whole-program convention/prototype/type propagation missing (§10 #2) |
| `src/nc/core/ir/cflow/{GraphBuilder,Graph,Region,StructureAnalyzer,LoopExplorer,Dfs,BasicNode,Node,Edge}.h/.cpp`, `Switch.h` | Snowman: region-reduction fixpoint (compound-condition → cyclic → block → conditional → switch), `COMPOUND_CONDITION` for `&&`/`||`, **jump-table-only switches** (resolved at IRGen). Ours: render-time `plan_loops` (while/do-while) + `plan_switch` (**compare-chain — ahead of Snowman**) + native jump-table reconstruction (`src/decompiler/jumptables.rs`, wired via `pattern.rs::resolve_jump_tables`) + textual `structure_loops`; x86 main path is text-only. Reducers use DFS, not `Dominators` | PARTIAL (amended) — simple shapes and native jump tables covered; no region graph/`COMPOUND_CONDITION`/break-continue data or `for`-induction/ternary |
| `src/nc/core/likec/*` (C-like AST: `Block`, `If`, `While`, `DoWhile`, `Switch`, `Break`/`Continue`/`Goto`, `StructType`, `FunctionPointerType`, ...; **no `For`**) | No `likec` AST. Shared form is `src/decompiler/ir.rs` flat IR (`IrValue`/`IrStmt` incl. `Phi`/`IrType`, `IrBlock`/`IrFunction`) with structure recovered at render time (`render_function_structured` plans) rather than as AST nodes | PARTIAL — structured *output* exists; structured AST nodes (typed `If`/`Loop`/`Switch`/`StructType` in the IR) do not |
| `src/nc/core/ir/cgen/{CodeGenerator,DeclarationGenerator,DefinitionGenerator,NameGenerator,Utils}.{h,cpp}` | Canonical rendering `src/decompiler/ir.rs render_function` / `render_stmt`, then 17 text frontends `src/decompiler/frontends/*.rs` behind `DecompilerBackend` (`src/decompiler/mod.rs`) | PARTIAL — writers exist over flat IR/text, not over a structured AST with separate declaration/definition generation |
| Optimisation/simplification: `src/nc/core/likec/Simplifier.{h,cpp}`, `src/nc/core/ir/misc/PatternRecognition.{h,cpp}` (RetDec suites are the larger reference, §2) | `src/decompiler/passes.rs`: const-fold, `copy_prop:204`, `expr_prop:279`, `simplify_algebra:776`, `dead_assign_elim`, `run_to_fixpoint:1187` / `run_default_passes` (wired at `mod.rs:49`); idioms in `src/decompiler/semantics.rs:45 recognize_idioms`. **Block-local by design** (`passes.rs:1-7`, no cross-BB facts) | PRESENT (basic, amended) — 5 passes + fixpoint + 3 idiom shapes; no cross-block RDA, branch/cast cleanup, or RetDec-style manager catalogue yet (§10) |

### 8.1 RetDec `bin2llvmir` optimisation catalogue (names only)

Source: `gh api repos/avast/retdec/contents/src/bin2llvmir/optimizations`
— 29 entries, all directories. Names verbatim, no per-pass description.
Note (2026-12-30): `types_propagator` is in this directory listing but is
**not** in the `share/retdec/decompiler-config.json` pass list that
actually runs (§2.5); the other writers (`writer_bc/ll/dsm/config`) are
diagnostics/output, not optimisations.

`asm_inst_remover`, `class_hierarchy`, `cond_branch_opt`, `constants`,
`decoder`, `dump_module`, `idioms`, `idioms_libgcc`, `inst_opt`,
`inst_opt_rda`, `main_detection`, `param_return`, `phi_remover`,
`provider_init`, `register_localization`, `select_functions`,
`simple_types`, `stack`, `stack_pointer_ops`, `syscalls`,
`types_propagator`, `unreachable_funcs`, `value_protect`, `writer_bc`,
`writer_config`, `writer_dsm`, `writer_ll`, `x86_addr_spaces`, `x87_fpu`.

## 9. Wider landscape: angr, Boomerang, revng (and neighbours)

Surveyed 2026-12-30 via `gh search repos "decompiler"` (40 results) plus
targeted `gh repo view` / `gh api .../git/trees/HEAD?recursive=1` /
`contents` reads. angr was cloned shallow+sparse to
`/tmp/opencode/angr-src` (`angr/ailment`, `angr/analyses/decompiler`);
Boomerang/revng/dewolf/FCD/Reko/SmartDec were read via `gh api` listings
and headers/READMEs, not cloned. Ghidra was skimmed only (already known;
`rz-ghidra`/`r2ghidra` are Ghidra bridges and were skipped per brief).
"Snowman/RetDec handled by sibling agents" — §9 covers the rest; the
Snowman sibling report was still pending at deadline (§3).

| Project (stars, lang, pushed) | Pipeline / IR | Structuring | Variable / type recovery | Adoptable technique (see §10) |
|---|---|---|---|---|
| **angr** `angr/angr` (9,574★, Python, 2026-12-30) | CFG (`analyses/cfg`) → VEX/P-code lift → **AILment/AIL** (`angr/ailment/`) → **Clinic** staged passes → structuring → C/Go/Rust codegen | Region overlay (`RegionIdentifier`) → `RecursiveStructurer`; engines **SAILR** (default, USENIX'24 Phoenix-based recursive), **Phoenix** (schema matching), **Dream** (`analyses/decompiler/structuring/`) | Two-level SSA (`Ssailification`, dominance frontier) → `_recover_and_link_variables`; **Typehoon** constraint solver over `SimType` + `CrossFunctionTypeInference`; `SReachingDefinitions`/`SLiveness`, `StackPointerTracker` | Skippable staged Clinic with graph snapshots; constraint-based type inference as an alternative to our lattice; recursive structurer that dissolves failed regions instead of failing the function |
| **Boomerang** `BoomerangDecompiler/boomerang` (408★, C++, 2020-12-28) | Loaders (ELF/PE/MZ/LE/Mach-O) → **SSL RTL** table-driven lift (`ssl/{RTL,RegDB,exp,statements,type,parser/SSL2*}`) → SSA (`PhiAssign`) → C codegen plugin | `codegen/c/ControlFlowAnalyzer` DFS stamping (`StructType`/`LoopType`/`CondType`, `TravType` loop/postdom/case passes) over `IRFragment`s | `ProcDecompiler` early/middle/late phases; **recursion groups** (call-graph SCCs analysed to fixpoint); `LivenessAnalyzer` + `InterferenceFinder` (SSA-version interference → connection graph); `CFGCompressor` | Recursion-group signature fixpoint for mutually-recursive procs; interference graph for variable coalescing. Caveat: IA-32/PPC/ST20 only — **no x86-64 target** in current README, so a model to copy, not a dependency |
| **revng** `revng/revng` (1,848★, C++, GPL-2.0 whole, 2026-12-28) | QEMU `libtinycode` (TCG) → **LLVM IR** (`lib/Lift/`) → EarlyFunctionAnalysis/ABI/stack passes → **Model** type system (`include/revng/Model/`) → Clift dialect (`lib/Clift*`) → C (`CliftEmitC`); lifted IR also **recompilable** to a binary | `RestructureCFG` (`DAGify`, `EnforceSingleExit`, scope-graph region passes) then Clift transforms (`LoopDetection`, `PromoteBreakContinue`, condition promotion) | `PromoteStackPointer` (`DetectStackSize`, bounds, segregation) → `LocalVariableBuilder`; **`TypeShrinking`** (SCCP value ranges → narrow integer types); ABI isolation (`FunctionIsolation/EnforceABI`) | Type-shrinking by value range; detect-stack-size + stack segregation before var recovery; single-exit/DAGify normalisation before structuring. Caveat: LLVM+QEMU/GPL weight — techniques only, per §6 non-goal |
| dewolf `fkie-cad/dewolf` (241★, Python, 2026-12-18) | Binary Ninja **MLIL** frontend (proprietary host) → pipeline (`dataflowanalysis`, `expressions`, `controlflowanalysis`) → C backend | **DREAM/DREAM++** restructuring (Yakdan et al.): acyclic/cyclic region finders, switch extractor, condition-aware refinement, readability refinement | `type_propagation`, liveness/reaching-defs commons, expression propagation (call/memory variants) | Acyclic/cyclic split + missing-case switch finder as structuring fallbacks; MLIL dependency limits reuse |
| FCD `fay59/fcd` (775★, C++/LLVM, dormant 2021-03-29) | Capstone → LLVM IR (x86-64 only) → AST pass suite (`ast/pass_*`, `pass_argrec/locals/regptrpromotion/memssa_dle/intnarrowing`) | Pattern-independent structuring (README claim) | `pass_argrec`, header-file prototypes | Decoupled/hackable pass design; header-derived prototypes. Dormant; `FUTURE.md` admits jump tables unsupported and globals poor |
| Reko `uxmal/reko` (2,649★, C#, GPL, 2026-12-19) | Many-arch frontends (`src/Arch/*`) → IL → SSA → structured C# IL output | Region structuring in core engine (not deep-read here) | **Braun et al. SSA** (RPO placement+renaming, placeholder/trivial phis, `doc/dev/ssa-aliasing.md`); sub-register aliasing via `StorageDomain` + generated `SLICE` alias assignments | Braun SSA as a simpler placement alternative; `StorageDomain` model for `rax/eax/ax/al` partial writes (relevant to our canonicalisation) |
| SmartDec `smartdec/smartdec` (422★, C++, dormant 2021-06-23) | `nc` library: loaders → `irgen` → `ir/{dflow,vars,types,calls,cflow,cgen}` + `likec` + `vsa` (value-set analysis) | `ir/cflow` structural analysis | `ir/vars`, `ir/types`, `vsa` | Ancestry only: Snowman's `src/nc/` skeleton is inherited from here (§3); no separate adoption beyond Snowman |
| Ghidra `NationalSecurityAgency/ghidra` (104,356★) — *skim only* | SLEIGH → **P-code** (address spaces ram/register/unique) → native C++ decompiler (`Features/Decompiler/src/decompile/cpp/{action,block,cover,…}`) | High-level action-based structuring over varnodes (known design; nothing new found in skim) | High-variable recovery over P-code SSA-ish form | Nothing adopted from skim; `rizinorg/rz-ghidra` (1,033★) / `radareorg/r2ghidra` (593★) are bridges to this core — skipped per brief |

Not surveyable as OSS decompilers: **Phoenix (Microsoft)** — `gh search`
found no Microsoft Phoenix compiler/decompiler repository; angr's
`PhoenixStructurer` (`structuring/phoenix.py:103`) is explicitly
"similar to the one in Phoenix decompiler (described in the phoenix
decompiler paper)" with stated improvements, i.e. the *algorithm* is
available via angr/SAILR, the Microsoft framework is not. `emea`
returned no `gh` hits; `EiNSTeiN-/decompiler` (536★, Python) is dormant
since 2016-01-28. Cutter/Rizin have no independent decompiler core via
`gh` search — their decompilation is the Ghidra bridge above.

### 9.1 angr in detail (`angr/angr:angr/analyses/decompiler/`)

- **IR — AILment.** `angr/ailment/expression.py`: atoms
  `Const/Tmp/Register/ComboRegister/IRegister/Phi/VirtualVariable`,
  ops `UnaryOp/BinaryOp/Convert/Reinterpret/ITE/Extract/Insert/Load/
  Call/Struct/Array/Let`, `DirtyExpression`/`VEXCCallExpression`;
  `statement.py`: `Assignment/WeakAssignment/Store/Jump/
  ConditionalJump/Return/Label/CAS/DirtyStatement/NoOp/
  IncompleteSwitchCaseHeadStatement`. Converters:
  `converter_vex.py` (primary, via pyvex) and `converter_pcode.py`.
  A Rust port mirrors it under `native/angr/src/ailment/`.
- **Clinic pipeline.** `clinic.py:212 ClinicStage` =
  INITIALIZATION → AIL_GRAPH_CONVERSION → MAKE_RETURN_SITES →
  MAKE_ARGUMENT_LIST → TRACK_STACK_POINTERS → CONSTANT_PROPAGATION →
  MAKE_CALLSITES → POST_CALLSITES → PRE_SSA_LEVEL0_FIXUPS →
  SSA_LEVEL0_TRANSFORMATION → PRE_SSA_LEVEL1_SIMPLIFICATIONS →
  SSA_LEVEL1_TRANSFORMATION → POST_SSA_LEVEL1_SIMPLIFICATIONS →
  RECOVER_VARIABLES → SEMANTIC_VARIABLE_NAMING → COLLECT_EXTERNS.
  Stages are individually skippable/bounded (`start_stage`/`end_stage`/
  `skip_stages`); `Decompiler` (`decompiler.py`) wraps it as
  CLINIC → REGION_SIMPLIFICATION → STRUCTURING → CODEGEN and exposes
  `cc_graph` / `graph` / `unoptimized_graph` snapshots (exact
  instruction↔AIL mapping only when requested). Complexity guards
  (`max_function_blocks` 50k, `max_ail_statements` 1M) fail fast with a
  named error instead of hanging on packer filler.
- **Two-level SSA + variable recovery.** `Ssailification`
  (`ssailification/ssailification.py`) runs twice (level-0/live-in
  pruning, then level-1 after callsite fixing) using iterated dominance
  frontiers; `_stage_recover_variables` (`clinic.py:1493`) calls
  `_recover_and_link_variables` (`clinic.py:4150`) which unifies
  register/stack/tmp vvars into `SimVariable`s, binds VLAs, then makes
  the prototype. Type evidence comes from **Typehoon** (constraint
  solver, `typehoon_cls` pluggable per flavour) seeded by
  `CrossFunctionTypeInference` and CC facts — a constraint design, not
  our merge lattice or RetDec's equation sets.
- **Structuring.** `RegionIdentifier` builds a region overlay;
  `RecursiveStructurer` structures overlay leaves recursively and
  *dissolves failures into the parent* (recording
  `structuring_failures`) rather than aborting. Default engine is
  **SAILR** (`structuring/sailr.py`: recursive Phoenix + targeted
  de-optimisation + post-dominator edge-virtualisation heuristics);
  `PhoenixStructurer` is schema matching on acyclic/cyclic schemas;
  `DreamStructurer` is the DREAM-style engine dewolf also builds on.
- **Pass catalogue.** `optimization_passes/` holds 60+ staged passes
  (`OptimizationPassStage` registry): deadblock removal, const-prop and
  its reverters, inlined `memcpy/memset/strcpy/strlen` simplifiers,
  stack-canary simplifiers, switch duplicators, `duplication_reverter`,
  code motion, ITE converters — i.e. RetDec-scale, but organised by
  *stage relative to SSA/variable recovery*, which is the part worth
  copying (§10).

### 9.2 Boomerang in detail (`BoomerangDecompiler/boomerang:src/boomerang/`)

- **Lift tables.** Machine semantics are data: `ssl/parser/SSL2Parser.y`
  / `SSL2Scanner.l` compile per-arch SSL descriptions into RTL
  (`ssl/RTL.h`: statement lists per native address; `ssl/exp/*`
  expression trees incl. `TypedExp`; `ssl/statements/*` incl.
  `PhiAssign`, `TypingStatement`; `ssl/type/*` full type hierarchy).
  Lifter and decompiler are decoupled by that table format.
- **Whole-program order.** `ProgDecompiler::decompile()` →
  `globalTypeAnalysis()` (comment admits: currently local-per-proc) →
  `removeUnusedParamsAndReturns()` → `fromSSAForm()`.
  `ProcDecompiler` (header-verified): *early* (sort CFG, number,
  dominators, phi placement, rename, propagation-for-preserveds) →
  *middle* (preservation…) → **recursion-group analysis** (call-graph
  SCCs re-analysed "till no change", so mutually recursive prototypes
  converge together) → *late* (remove unused). Indirect calls and
  function-pointer assignments are converted to direct calls and
  recursively decompiled on the fly.
- **Variable recovery.** `decomp/LivenessAnalyzer` (per-fragment
  live-in/out, phi-aware), `decomp/InterferenceFinder` ("more than one
  version of a variable live at the same program point" → connection
  graph) — exactly the interference/coalescing substrate our missing
  `vars` pass needs (§8, §10). `CFGCompressor` (empty jumps/orphans/
  fallthroughs) is a cheap pre-clean.
- **Structuring at codegen.** `boomerang-plugins/codegen/c/
  ControlFlowAnalyzer.h` stamps fragments by DFS (`loop`, postdom,
  case-head traversals) into `Loop/Cond/LoopCond/Seq` headers with
  `PreTested/PostTested/Endless` loops and `IfThen/IfThenElse/IfElse/
  Case` conditionals; unstructured jumps (`JumpInOutLoop`,
  `JumpIntoCase`) are classified, not hidden.

### 9.3 revng in detail (`revng/revng:lib/`, `include/revng/Model/`)

- **Lift.** QEMU fork exposes TCG via `libtinycode-*`; `lib/Lift/`
  (`Lift`, `InstructionTranslator`, `JumpTargetManager`,
  `VariableManager`) emits LLVM IR, inlining helper functions from
  clang-produced `.bc`. Discovery is worklist-based over jump targets
  (rodata pointer scan → entries → direct targets → indirect-target
  analyses). The in-tree `docs/Overview.rst` warns it is "significantly
  outdated"; the `lib/` tree is the current truth.
- **Pre-decompiler stack/ABI work.** `EarlyFunctionAnalysis`
  (`DetectABI`, `AnalyzeRegisterUsage`, `CFGAnalyzer`,
  `SegregateDirectStackAccesses`), `FunctionCallIdentification`
  (prunes spurious `ret` successors), `FunctionIsolation/EnforceABI`
  (isolates raw-ABI functions behind C-ABI wrappers),
  `PromoteStackPointer` (`DetectStackSize` →
  `ComputeStackAccessesBounds` → segregation/probes).
- **Types after locals.** `LocalVariables/LocalVariableBuilder`, then
  `TypeShrinking` (`TypeShrinkingAnalysis`, `EarlyTypeShrinking`,
  `SCCPValueRanges`): a value proven to stay in a small range gets a
  narrowed integer type — information our pattern lifter discards.
  The `Model` layer (`Binary/Function/Type/StructDefinition/ABI`,
  `Model/Pass/{DeduplicateEquivalentTypes,PurgeUnnamedAndUnreachableTypes,FlattenPrimitiveTypedefs}`)
  is a deduplicated, serialisable type system between analysis and
  emission — the strongest reuse-by-copying candidate unit in revng.
- **Emission.** `RestructureCFG` (single-exit + DAGify + scope graphs)
  → Clift MLIR dialect (`lib/Clift*`) → `CliftTransforms`
  (`LoopDetection`, `PromoteBreakContinue`, `While/DoWhileConditionPromotion`,
  `TightenVariableScopes`, `TypeRefinement`) → C backend
  (`CliftEmitC`). Two-stage structuring (CFG normalisation, then
  dialect transforms) is the adoptable shape; the LLVM/QEMU bulk is not.

### 9.4 dewolf, FCD, Reko, SmartDec (brief)

- **dewolf** (`fkie-cad/dewolf:decompiler/pipeline/`): BN MLIL in;
  `dataflowanalysis/{type_propagation,expressionpropagation*,
  deadcodeelimination}`, `expressions/{expressionfolding,edgepruner}`,
  `controlflowanalysis/restructuring_commons/{acyclic_restructuring,
  cyclic_restructuring,region_finder/{acyclic,cyclic,abnormal_loops},
  switch_extractor,loop_structurer}` + condition-aware/readability
  refinement; C out via `backend/{codegenerator,codevisitor}`.
  Adoptable: the acyclic/cyclic region-finder split and missing-case
  switch recovery as fallbacks when single-entry plans fail.
- **FCD** (`fay59/fcd:fcd/`): `pass_argrec`, `pass_locals`,
  `pass_regptrpromotion`, `pass_memssa_dle`, `pass_intnarrowing`,
  `pass_signext` over LLVM-then-AST; headers supply prototypes.
  Dormant and x86-64-only; value is the decoupled-pass example.
- **Reko** (`uxmal/reko:doc/dev/ssa-aliasing.md`): Braun SSA needs no
  dominator tree (RPO walk + placeholder phis + trivial-phi removal);
  partial-register aliasing is modelled explicitly (`StorageDomain`
  shared by `rax/eax/ax/ah/al`, generated `SLICE` alias assignments)
  *before* SSA so symbolic execution stays sound. Directly relevant
  to our `canonical_reg` handling.
- **SmartDec** (`smartdec/smartdec:doc/developer/main.tex`): the `nc`
  library Snowman forked — `ir/{calls,cflow,cgen,dflow,types,vars,usage}`,
  `likec`, `vsa`, `crec` (C++ class/exception reconstruction). Cite it
  as Snowman ancestry (§3), not as a separate adoption source.

## 10. Consolidated ranked adoption roadmap

Merges §6 (original P0–P3), the RetDec report's ranked list (LTI #1 …
bracket managers #12, deprioritise emulation #13), the Snowman report's
ranked list (§5: sized lift #1 … nocode dumps #12), and §9. Ranking key:
C/C++ output payoff per effort, gated by
prerequisites. The load-bearing structural note from the RetDec report
applies throughout: RetDec runs reaching-definitions *whole-module,
twice* (`inst_opt_rda`, `stack`, `param_return`, `simple_types` all
consume it) and our SSA (same information) is not what the main
pseudocode path consumes — porting pass *bodies* without that substrate
will silently underperform upstream. Hence rank 0.

| Rank | Item | Borrow from | Lands in | Prereq / why first |
|---|---|---|---|---|
| 0 | **Consume SSA/RDA in the main path** (or add an RDA pass over `cfg.rs`): run `passes`/`types` over SSA output instead of block-local text; keep `--ssa` as oracle | RetDec `analyses/reaching_definitions` substrate; angr Clinic SSA levels + `SReachingDefinitions` | `src/decompiler/{mod,passes}.rs` wiring (`decompile_via_ir` path) | Prerequisite for #2, #3, #5, #7; today block-local passes (`passes.rs:1-7`) cannot see cross-block arg setup, joins, or dead assignments |
| 0b | **Sized-Term lift + location identity** (Snowman P0 #1/#2/#11, the deepest gap): x86 lifter emits typed trees with bit-size+signedness per node and explicit extend/truncate nodes (kill lift→text→reparse; text lifter becomes demo-only); adopt `Loc{domain,bit-addr,bits}` as the def/use/type key so sub-registers/stacks/globals unify by overlap, incl. the cheap x86-64 `upper32=0` patch | Snowman `irgen/Expressions.h` + `Term.h` size invariants + `MemoryLocation.h`; Reko `StorageDomain` (same idea, §9.4) | `src/decompiler/pattern.rs` lifter → `src/decompiler/ir.rs` (`IrExpr` sizes, location keys in `ssa.rs`/`passes.rs`) | #0 companion. Prerequisite for #2/#3/#5/#7 landing safely; every downstream text fragility (`Unknown`/`Raw`, name matching) traces here. Effort large, payoff highest |
| 1 | **LTI-style prototype DB — seed landed, scale remains**: `.siglist` `proto=`/`decl=`/`header=`/`lang=`/`conv=` + 15-entry `BUILTIN_PROTOTYPES` (`libmatch.rs:222-278`) + call-site prototypes (`prototypes.rs`); next: JSON `{name,decl,header,params[],ret_type}` + type-ids, format-gated (`cstdlib`+`linux` ≈ 4.2k first), consulted by `infer_signature`/`infer_call_sites` and header hints | RetDec `support/types/*.json` + `providers/lti.cpp` (gating) | data files + `src/signatures/` lookup feeding `prototypes.rs`/`types.rs` | Highest payoff/effort (RetDec #1). Needs #2's prior/evidence merge (`PRIORITY_LTI < PRIORITY_DEBUG` pattern) to compose |
| 2 | **Cross-function param/return inference**: collect arg-setup evidence at all call sites over CFG/SSA (defined-in-flow, not merely read), filter, propagate through wrappers (`this`, sret), fix prototypes globally; add `Convention` objects (GP/FP/stack groups, callee-cleanup) selected by OS/format+`ret imm`/`@N`, and re-run passes/types after signatures (two-round) | RetDec `param_return` collector/filter/propagate; Snowman `SignatureAnalyzer` intersection + `Hooks` + `CallingConventions` data (ABI facts; his 64-bit OS-default without usage scoring need not be copied); angr Clinic MAKE_CALLSITES + Typehoon cross-function | new whole-`Database` pass feeding `types.rs` | #0/#0b. `prototypes.rs` now does caller→callee (call-site→prototype) recovery for x86 Ms64/SysV64/i386 and non-x86 ABI-table integer registers, but still lacks fp/sret/stack args and two-round callee→call-site propagation, and misses args set across blocks/after calls at -O2 |
| 3 | **Signedness voting, then ptr-equations**: vote Signed/Unsigned from sext/zext, FP-conversion tags, signed div/cmp operands; then ptr-to equation sets from load/store/address-of/arg relations | RetDec `expr_types_analysis` voting + `simple_types` EqSets; angr Typehoon constraints as alternative design | `src/decompiler/type_recovery.rs` (heuristic signedness voting exists; ptr-equations still missing) | Cheap first half fixes wrong `unsigned` on loop conditions/casts; signedness voting now exists in `type_recovery.rs`, ptr-equations remain missing (§2.5) |
| 4 | **Idiom exchangers, compiler-gated**: magic-constant div/mod → `/`/`%`, signed div/mod by 2ⁿ, float abs/copysign/neg tricks, `xor -1`→`~x`, cmp-with-0; select set by detected compiler×arch | RetDec `idioms_{common,gcc,llvm,magicdivmod}` (~67, complex-first) + `getCompilerAnalysis`; keep our LibMatch for library bodies | `src/decompiler/semantics.rs` (extend `recognize_idioms`) | #0 partial (multi-BB idioms need CFG facts); near-zero marginal gating cost once #9's structured result exists |
| 5 | **Variable recovery (`vars`) + liveness-as-DCE**: location-keyed reaching-defs → def-use union-find variables (Snowman's exact rule) + global overlap sweep; root-seeded live-term set doubles as whole-function dead-code elimination and single-use copy substitution (dominance/movability-guarded) | Snowman `ir/vars/VariableAnalyzer` + `ir/liveness` + cgen substitution (adopt consumers over our SSA, *not* his no-SSA core); Boomerang `InterferenceFinder` if splitting is ever needed (Snowman deliberately does not split); angr `_recover_and_link_variables` | new `src/decompiler/vars.rs` + liveness in `passes.rs`, between SSA and frontends | #0/#0b. Turns register-renaming logs into locals; still MISSING (§8) |
| 6 | **Structuring completeness + jump tables**: region tree with compound conditions (`&&`/`||`), if/else + while/do-while as data, break/continue by target identity; **resolve jump tables at lift time** (read table bytes, cap+validate targets, absorb bounds-check) and render real cases; keep our compare-chain switch (ahead of Snowman) | Snowman `cflow` reducer priority + `DefinitionGenerator.makeJump` + IRGen jump-table recovery; dewolf DREAM fallbacks; angr SAILR/Phoenix recursive structurer; revng single-exit/DAGify pre-normalisation; Boomerang DFS stamping | `src/decompiler/ir.rs` (+ structured stmt kinds long-term) | #5 for clean scopes. Today jump-table switches degrade to `/* jump table */` + goto soup (§8) |
| 7 | **Missing HLL optimizers + typed-AST simplifier**: `deref_to_array_index`, `empty_array_to_string`, `c_array_arg`, declare-at-first-use, `self_assign`, whole-function `dead_code`, `bit_op_to_log_op`, `while_true_to_for_loop`; re-express algebra/cast/boolean simplifications once on typed trees before frontends | RetDec `optimizer_manager` (31+ passes, §2.7); Snowman `likec/Simplifier` (716 lines, type-aware, run-once placement) | `src/decompiler/passes.rs` scoped to typed-tree nodes (textual fallback) | #0/#0b, #3. Several need typed exprs — both reports scope these to tree nodes |
| 8 | **Semantic var naming tables**: param/result names per known func (`memcpy→dest_mem/src_mem/n`, `strlen→str/len`) + header lists, applied as rename map | RetDec `semantics/{libc,win_api}_semantics` tables; angr `SemanticNamingOrchestrator`; Snowman `NameGenerator` naming only (no semantics tables) | data tables + rename step in `types.rs`/`mod.rs` | Pure data, immediate readability win; share plumbing with #1 |
| 9 | **Structured cpdetect-lite + main detection**: `{name,version,method,strength}` from `.comment`/`.note`, DWARF producer, PE rich header, sections, imports; trace `_start`→`__libc_start_main` for `main` (replace name==`main`); prune unreachable funcs | RetDec `cpdetect` results + `main_detection`/`select_functions`; ours `guess_compiler`/`detect_libc` as seed | `src/formats/` facts → `Database` | Cheap; gates #4/#2 and fixes stripped output. Full signature/YARA search is stretch |
| 10 | **Value-range type-shrinking + sub-register aliasing + zero-extension**: narrow ints from proven ranges; shared storage domains + slice assignments for `rax/eax/ax/al`; insert `upper32=0` at lift on 32-bit writes | revng `TypeShrinking` (SCCP ranges); Reko `StorageDomain`/`SLICE`; Snowman `X86MasterAnalyzer` zero-extend patch (cheap, do early in #0b) | `src/decompiler/types.rs`; lifter/SSA alias handling | #0/#0b, #3. Range/width facts are currently discarded at lift time |
| 11 | **Struct-offset types + C++ classes**: record `(pointee, byte-offset)→field-type`, materialise `s0{…}` declarations, render `p->f8`; vtable layout + `this` types; feed demangled param/return types into signature priors | Snowman `TypeAnalyzer` offsets + `makeStructuralType` (enabled by default — populated, not just node types); RetDec `class_hierarchy` + `demangleFunctionToCtypes`; SmartDec `crec` lineage | `types.rs`/`ir.rs` + `src/symbols/` + C++ frontend | Strictly downstream of #3/#5/#0b (Snowman #10); largest C++ payoff, sequence last among features |
| 12 | **Debug/dump surface + deprioritised**: DOT dumps for CFG/regions/strucuring (Snowman `nocode --print-cfg/--print-regions`; ours `--ssa` analogue) when #6 lands. **Not adopted**: `llvmir-emul`-style emulation (not in RetDec default pipeline; debuggers execute real binaries); API-call-sequence finders (opt-in upstream); CFG/CG image writers; bracket-manager split (hygiene); RetDec LLVM backend, revng whole (GPL/QEMU/LLVM), Boomerang port (no x86-64), Snowman non-SSA core/uDis86/Qt, `<4096` pointer heuristic + `factor_` in first type pass, rz-/r2-ghidra bridge | Snowman `nocode`; RetDec/Snowman reports' explicit non-goals | CLI flags in `src/main.rs` | Recorded so not re-litigated per-release; revisit only on stated requirement |

Snowman-specific sequencing note (report §5 ranked #1–#12, GPL-3.0 ideas
only): his P0 path — **#1 sized-Term lift → #2 `MemoryLocation` identity →
#3 vars/dflow → #4 Convention objects + two-round signatures** — is the
deepest single-source path and is folded above as #0b + #5 + #2 (with
RetDec's `param_return` preferred for cross-function evidence and angr's
Typehoon as the constraint alternative for #3). Where we already beat
Snowman, keep ours: real SSA/phi, compare-chain switches, library
idioms (`semantics.rs`), sret/variadic cases, 11 writers vs his one
printer, ~20-ISA decoders vs his 2. Where Snowman beats us: sized lift
directly from instructions (vs text-first x86 lifter — root bottleneck),
location-keyed reaching-defs feeding union-find vars/types, Convention
objects + interprocedural signature intersection in two rounds (vs
`prototypes.rs`'s caller→callee recovery (x86 conventions + ABI-table
non-x86 integer registers) without two-round propagation, and the x86
lifter still defaulting its header to `__fastcall`),
region structuring with compound conditions, and lift-time jump tables.