# Decompiler quality: Hex-Rays feature checklist vs. DecompilationCraft

Status of the decompiler core against the features Hex-Rays is defined by,
as implemented in this tree today. Every claim below is from code
inspection of `src/decompiler/{pattern,ssa,passes,types,cfg,mod}.rs`,
`src/decompiler/ir.rs`, `src/decompiler/frontends/`, `src/disassembly/rtti/`,
`src/symbols/` and `src/signatures/` — not from the README's self-image
(which is honest about the same gaps: `README.md:84,262`).

## How to read this

Status vocabulary:

| Status | Meaning |
|---|---|
| **Implemented** | Real algorithm in-tree, unit-tested, and on the path that produces pseudocode output. |
| **Implemented (off-path)** | Real algorithm, tested, but its result does not drive the pseudocode that users see (display/dump only, or non-x86 only). |
| **Partial** | A real but narrow/heuristic version; the common Hex-Rays cases outside that narrow shape fall back to goto/text. |
| **Stub** | Shape exists in the output vocabulary (a keyword, a comment) but carries no recovered targets/types. |
| **Missing** | No code path. |

## Current pipeline (context for every gap below)

There are effectively **two** decompilation paths, and they do not merge:

```
x86 path (the default for real x86 files):
  pattern::lift (text, linear) ──────────────────────────────▶ pseudocode lines
  pattern::lift_ir (same text, re-read as one Raw IR block)
        └─▶ passes::run_default_passes ─▶ types::infer_types ─▶ (decl retype only)

non-x86 path:
  pattern::generic_lift ─▶ lift_ir ─▶ passes ─▶ ir::render_pseudo
        └─▶ cfg::build_cfg + dominators + find_loops ─▶ while/do-while structuring

SSA path (parallel, display only):
  ssa::lift_to_ssa / ssa::ir_to_ssa ─▶ construct_ssa (real phis) ─▶ --ssa dump / SSA tab view
```

The split is explicit in `src/decompiler/mod.rs:57-84`
(`decompile_via_ir`): x86 returns `pattern::lift(...)` directly, everything
else returns `ir.render_pseudo()`. The SSA result is never fed back into
pseudocode rendering (`decompile_ssa_lines` is used only by the GUI SSA
tab, `src/gui/app.rs:498`, and the `--ssa` CLI dump, `src/main.rs:218`).
Language "frontends" (`frontends/{cpp,java,csharp,rust,go,vb6,pascal,ada}.rs`)
are token-level restyles of the canonical lines — each head-of-file calls
`canonical_lines` and maps type/identifier tokens — not separate lifters.
Exception at the wrapper level: `VbBackend` (id `vb6`) routes
`vb_pcode`/`vb6`/`vb5` bodies with instructions to `bytecode::pcode`
(stack simulation over the `vb_pcode` sweep) before `frontends::vb6` is
consulted; native bodies keep the restyle path.

## Summary table

| # | Hex-Rays feature | Ours | Status |
|---|---|---|---|
| 1 | Microcode SSA | Proper SSA construction (dominators + pruned phis + rename) over stringly-typed expressions, plus a Hex-Rays-style typed microcode engine over our IR (`microcode.rs`); no Hex-Rays microcode, maturity levels, memory SSA, or optimisation on SSA | **Partial** (algorithm real, off-path) |
| 2 | Type system | Ranked scalar evidence over names (`int`…`char*` plus `float`/`double` from typed IR and scalar x86 SSE / AArch64 FP / RISC-V F-D instructions); no pointer-to-type in the scalar lattice; DWARF type DIEs populate `LocalType`/`var_types` and seed debug priors + exact-offset `p->field` rewrites (prototype or DWARF frame), but no full C type lattice or general cast/pointer inference | **Partial** |
| 3 | Structuring (ctree / goto reduction) | x86: forward-`if` only (≤48 insns) plus canonical text folds. IR: `while`/`do-while` with `break`/`continue`, else/else-if diamonds and chains, two-block short-circuit `&&`/`||`, ternary assignment/return diamonds, jump-table `switch`; compare-dispatch chains, multi-exit diamonds and complex regions stay `goto` | **Partial** |
| 4 | Switch / jump tables | Native indirect-jump table recovery from image bytes (`jumptables.rs`), but no compare-chain trees; CIL/JVM `switch` is a printed stub that discards targets | **Partial** (native jump tables; stub in bytecode paths) |
| 5 | Loop canonicalisation | Natural-loop *detection* is real (`cfg.rs`); canonicalisation covers `while`/`do-while`, with grouped same-header back edges as `continue` and a single dominated adjacent exit as `break`; no `for`, nested-loop break/continue conversion is skipped, and x86 output never reaches the IR structurer (textual folds only) | **Partial** (off-path for x86) |
| 6 | Variable recovery / liveness | Stack slots + one var per register, flow-insensitive; real name-level liveness exists inside SSA phi pruning but is not used for recovery | **Partial** |
| 7 | Calling-convention arg recovery | `prototypes.rs` recovers x86 prototypes from call sites (SysV64/Ms64 + i386 cdecl/stdcall/fastcall/thiscall/pascal; float/double from XMM) and non-x86 integer ABI-table candidates (ARM/AArch64/MIPS/PPC/RISC-V via `abi.rs`) plus built-in catalogue; x86 lifter headers default to `__fastcall` (recovered SysV/Ms64 prototypes now drop it in `adopt_recovered_prototype`); no fp/sret/stack args, varargs, struct-return, or pointer types | **Partial** |
| 8 | STL / RTTI propagation | RTTI recovery into `LocalType` is real (Itanium/MSVC/Delphi/FPC); `rtti::propagate` renames unnamed vtable targets, builds `<Class>_vtable` types/typed globals, types `this` from RTTI method markers and types provable `this` call arguments. No full virtual-call rewrite or STL recognition | **Partial** (bounded propagation, no STL) |
| 9 | Inlined-function recognition | DWARF `DW_TAG_inlined_subroutine` → log marker + synthetic empty function. No pseudocode expansion, no binary-pattern recognition without DWARF | **Partial** (metadata only) |
| 10 | Optimisation passes | Two block-local passes (`const_fold`, `dead_assign_elim`) to a fixpoint; nothing global, nothing on SSA, and x86 text output bypasses them | **Partial** |

## 1. Microcode SSA — Partial (real SSA + Hex-Rays-style microcode engine over our IR)

Hex-Rays lifts to typed microcode (`mop_t` operands with size/type),
runs it through maturity levels (`MMAT_GLBOPT1/2/3`, `MMAT_LVARS`…)
with global optimisations, then emits a ctree. Ours has a Hex-Rays-style
typed microcode engine over our own IR (`src/decompiler/microcode.rs`:
sized/signed `mop` operands, typed bit-slice locations, CFG blocks,
reaching definitions/liveness/propagation/algebraic simplification to a
bounded fixpoint) — an original Rust layer, not Hex-Rays microcode, with
no ctree or microcode→C path and no consumption by the C-pseudocode
renderer (`src/decompiler/pattern.rs:6-9` describes that lifter alone).
The typed engine's `Mcode` now carries the SDK integer/carry/flag, control,
stack and FP opcode groups directly (52 direct `mcode_t` slots; `Cmp` expands
to `m_setcc` 0x20..0x29 and constant `Mov` to `m_ldc` 0x03, with the ten
`m_jnz`..`m_jle` slots covered by `Cmp`+`Jcnd` instead of duplicates), lowers
integer casts to `m_xds`/`m_xdu`/`m_low` and F32/F64 arithmetic/conversions to
the `m_f*` group, recognises indirect calls as `m_icall`, and exposes
`m_jtbl` via `make_jtbl`/wire encoding (`lift_ir` keeps compare-chain
switches). `MopKind` adds `mop_str`, `mop_a`, `mop_l` (bit-slice local) and
`mop_c` cases alongside the existing sized locations/constants; `mop_d`,
`mop_f`, `mop_h`, `mop_fn`, `mop_p`, `mop_sc` remain unmodelled. Natural-loop
analysis (`microcode::find_loops`/`back_edges`) uses dominator back edges, and
the optimizer keeps loop-carried definitions and only constant-folds a `Phi`
when every arm agrees. There is still no lvar/use-def-chain API beyond
`Minst::uses`/`defs` and `reaching_definitions`.

What *is* real, in `src/decompiler/ssa.rs`:

- Proper SSA construction over a CFG (`construct_ssa`,
  `ssa.rs:2009-2050`): basic blocks at leaders (`ssa.rs:286-350`),
  Cooper et al. dominators (`compute_dominators`, `ssa.rs:1443-1520`),
  Cytron iterated-dominance-frontier phi placement **pruned by
  name-level liveness** (`place_phis` + `compute_live_in`,
  `ssa.rs:1620-1722`), and dominator-tree renaming with per-variable
  version stacks (`ssa.rs:1724-2004`). This is a genuine implementation,
  with diamond/loop phi tests (`ssa.rs:2148-2231`).
- Two lifters feed it: directly from instructions (`lift_to_ssa`,
  x86-shaped, `ssa.rs:400-760`) and from the shared IR (`ir_to_ssa`,
  `ssa.rs:1090-1356`).

What's missing versus microcode:

- **Expressions are stringly typed.** `SsaExpr::Op { op: String, .. }`
  and `SsaExpr::Unknown(String)` (`ssa.rs:63-79`); sizes/signedness
  exist only in the parallel `ir.rs` tree types (`BinOp`/`IrType`,
  `src/decompiler/ir.rs:19-153`) and are mostly *not* produced by the lifters
  (see §2). There is no per-instruction maturity, no block-level
  optimisation sequence, no phi simplification.
- **No memory SSA / aliasing model.** `Store` has no versioned memory
  operand (`ssa.rs:149-152`); a load through an aliasing pointer and a
  stack-slot load are indistinguishable to later passes.
- **No call clobber modelling.** Documented limitation,
  `ssa.rs:31-32`: "Calls still define only `rax`, as in the linear
  lift". Any register the callee may legally clobber keeps its SSA
  version across the call.
- **IR tree expressions degrade to text.** "Tree expressions have no
  SSA tree yet" — they are rendered to a display string and
  re-versioned by token matching (`ssa.rs:1333-1337`).
- **Dead ends:** unreachable blocks keep linear numbering and take no
  phis (`ssa.rs:26-35`).

And the structural point: SSA output is a *view* (GUI tab / `--ssa`
dump), not an intermediate. Hex-Rays optimisations on SSA are what make
its pseudocode clean; ours cannot benefit until rendering consumes SSA.

## 2. Type system — Partial (scalar/float name evidence + DWARF debug priors)

Ours is a Snowman-style usage-based guesser, deliberately documented as
name-based and "not flow-sensitive" (`src/decompiler/types.rs` module docs).

- Evidence is ranked `Pointer > F64 > F32 > Int64 > Int32 > Int16 > Int8`
  from dereferences, access sizes, register spellings (`al`/`eax`/`rax`),
  large immediates, string literals and `&x`. Copies propagate evidence
  both ways to a fixpoint, capped at 20 iterations. A pointer still outranks
  a float.
- Floating-point evidence (`types.rs` `collect_fp_evidence`) comes from:
  - typed IR (`IrValue::Typed`, `IrExpr::Cast`/`Load` with
    `IrType::F32`/`F64`, including typed `BinOp` trees) — cast sources stay
    integer (`(double)x` types the destination, not `x`);
  - x86 SSE scalar instructions (`movss`/`movsd`, `addss`/`addsd`/
    `subss`/`subsd`/`mul*`/`div*`, `sqrt*`, `max*`/`min*`, `comis*`/
    `ucomis*`, `cvtsi2ss`/`cvtsi2sd`, `cvtss2sd`/`cvtsd2ss`,
    `cvttss2si`/`cvttsd2si`/`cvtss2si`/`cvtsd2si`, plus VEX `v*` scalar
    forms), with conversion sources/destinations kept integer where the
    instruction says so;
  - AArch64 scalar FP (`fadd`/`fsub`/`fmul`/`fdiv`/`fmul`/`fneg`/`fabs`/
    `fsqrt`, `fmov`/`fcvt`/`scvtf`/`ucvtf`/`fcvtzs`..., `fcmp`, scalar
    `ldr`/`str` with `s`/`d` registers);
  - RISC-V F/D extension (`flw`/`fld`, `fadd.s`/`fadd.d` and siblings,
    `fsqrt.*`, `fmin`/`fmax`/`fsgnj*`/FMA, `fsw`/`fsd`, `fcvt.*`,
    `feq`/`flt`/`fle`, `fclass`, `fmv.*.x`/`fmv.*`).
  The x86/AArch64/RISC-V lifters emit typed `Assign`s (x86 compares carry a
  raw typing hint) and the raw-text scan also accepts C-style
  `float`/`double` declarations and assignment casts. Destination and
  operand variables/return values become `float`/`double`; an integer-only
  function stays at the integer rules below.
- The output vocabulary is thirteen spellings: `int`, `unsigned int`,
  `unsigned char`, `signed char`, `short`, `unsigned short`, `long`,
  `unsigned long`, `void*`, `int*`, `char*`, `float`, `double`.
  Consequences:
  - **Floating point is scalar evidence only.** Packed/vector FP, x87,
    half precision, `long double` and `float*`/`double*` pointer-to-type are
    not modelled (`IrType` has scalar `F32`/`F64` only; a dereference of
    FP memory still yields `void*`/`int*`). Evidence is still
    flow-insensitive name-based; a variable with no typed-IR or scalar FP
    instruction evidence stays integer.
  - **No pointer-to-type, struct, union, enum, array or function
    types** as base variable types. `IrType::Ptr` is a flat `void*`
    (`ir.rs:32,61`); there is no pointee chain in this layer.
  - One name reused for two unrelated values gets the strongest
    evidence for either.
- Consumption is mostly declaration retyping: `canonical_lines` retypes
  bare declaration lines (`int v3;` → inferred type) by string matching
  (`src/decompiler/mod.rs:94-120`), and `debug_type_priors` feeds
  prototype/STABS and DWARF `dwarf_frame.var_types` as `PRIORITY_DEBUG`
  priors. `apply_header_fidelity` hydrates its `HdrVar` map from those
  DWARF types even when `Function::prototype` is empty, so exact-offset
  dereferences rewrite to `p->field` from DWARF-derived structs; expression
  casts and general pointer arithmetic still use the pattern lifter's own
  width heuristics.
- `src/decompiler/type_recovery.rs` adds dataflow-driven signedness voting,
  value-range type shrinking, struct-offset recovery, conservative
  array/union/enum evidence and pointer-to-aggregate propagation:
  - structs materialise into `Database::local_types` (`s_<base>`), merge
    into debug layouts without overwriting fields, and recovered bases and
    pointer copies render as `base->field` and get `struct s_* *` in
    declarations/prototypes (`src/decompiler/mod.rs`); debug priors still
    win.
  - arrays are emitted as array field types (`int[3]`) from uniform
    strided/indexed evidence (`p->f[i]` or at least three adjacent
    constant-index accesses of one type) and render indexed member
    placeholders; bounded index ranges supply counts when bounds are
    known, otherwise a lone indexed access keeps a scalar field.
  - unions are recorded only when incompatible field types share an offset
    in mutually exclusive CFG branches (`u_<base>`, overlapping fields);
    same-width signedness conflicts stay one field and member rewriting
    never guesses a shared offset.
  - enums are bounded recommendations from 2..=16 equality/switch constants
    (`recover_enum_candidates`), not applied automatically because the
    recovered values have no symbolic names.
  - residuals: no pointer equations or general pointer-to-type lattice,
    no ctree types; the integer voting/shrinking layers do not retype the
    `float`/`double` types inferred by `types.rs` (their `int_rank` skips
    non-integer spellings); array members cover recovered struct fields
    (raw stack-array element typing stays the cruder `char name[N]`);
    unions require CFG-exclusive branches (single-block `Raw` pseudo
    `if`/`goto` bodies are not observed); enum suggestions remain
    unrendered.
- Debug-info types are **partially** consumed: DWARF simple locations and
  location lists resolve to `name@loc` / `DwarfFrameInfo` facts
  (`src/symbols/dwarf.rs`), type DIEs resolve `LocalType`s (structured
  members/offsets, bitfield widths appended as `name:bits`, unions,
  enumerators, typedef-copied layouts, canonical pointer/array/typedef/
  qualifier/base-encoding/function-pointer type names), and
  `DwarfFrameInfo.var_types` is used by the decompiler priors and member
  rewrite above. Residuals: no namespace qualification, anonymous aggregate
  field types stay empty, DWARF 2-4 bitfield offsets assume little-endian,
  `LocalType` has no separate bitfield/array-bound slots, array bounds
  without constant subrange attrs render `[]`, and PDB TPI types are not yet
  a full C type lattice (the decompiler does not evaluate compound location
  expressions or reconstruct general C types from usage).

## 3. Structuring — Partial (diamonds, short-circuit, ternary, loop break/continue)

Hex-Rays builds a ctree: sequence, `if/else`, loops with
`break`/`continue`, ternary, short-circuit `&&`/`||`, `switch`, with
goto reduction as the fallback. Ours has two structurers:

- **x86 pattern lifter.** `lift_range` recognises exactly one shape:
  a forward conditional jump over a clean block (target ahead, ≤48
  instructions, no jump out of or within the block —
  `block_clean`, `src/decompiler/pattern.rs:1037-1048`). It emits
  `if ( negated ) { … }` (`pattern.rs:952-984`). There is **no `else`
  reconstruction, no else-if chains, no ternary, no short-circuit
  merging** in this lifter — anything else is `if (c) goto LABEL_n;` /
  `goto LABEL_n;` (`pattern.rs:989-1014`). Its own header: "loops stay
  `goto`s unless they are the simple forward-if shape"
  (`pattern.rs:6-7`). Canonical text folds after lifting add
  `if/else` (`fold_goto_over_else`), single-exit `if`, loop
  `break`/`continue` and `for` re-rolling (`structure_loops` /
  `improve_originality`, `src/decompiler/mod.rs`), but do not merge
  short-circuit conditions or ternary diamonds and still do all of it
  by string/topology rewriting.
- **IR renderer.** `render_function_structured` (`src/decompiler/ir.rs:581-606`)
  plans loops (see §5), compare-chain/jump-table `switch`, and bounded
  conditional regions (`plan_if_regions`, `ir.rs:3183-3348`):
  - `if`/`else` and `else if` chains from contiguous diamond/chain
    CFG regions whose arms are single straight-line blocks sharing one
    join (`plan_if_header` / `validate_if_node_top`, `ir.rs:2826-2999`);
    single-arm diamonds read `if (c) { … }` with the condition negated
    when the guarded body is the fallthrough arm.
  - short-circuit `&&`/`||` when a branch-only conditional block with a
    single predecessor feeds the same successor as the header branch,
    using side-effect-free simple condition text and De Morgan
    negated-condition cleanup (`effective_conditional_branch`,
    `ir.rs:2660-2737`).
  - ternary `dst = c ? a : b;` and `return c ? a : b;` for a diamond
    whose arms are one simple assignment to the same lvalue or both
    `Return(Some(expr))`, with simple side-effect-free expressions
    (`plan_ternary_at`, `ir.rs:3062-3160`).
  - Conservative guards leave `goto`: complex/multi-block arms,
    non-contiguous layout, external predecessors into a consumed arm,
    distinct arm exits, side-effecting/call expressions, and
    equality-constant dispatch chains (`x == 1` / `x == 2` chains) that
    belong to the compare-chain switch planner or stay as `goto`.
- The `pseudo` keyword table knows `else`/`switch`/`case`/`break`/
  `continue` (`src/disassembly/pseudocode.rs:35`) for highlighting, and
  the IR renderer now emits `else if`, `break`, `continue`, ternary and
  `&&`/`||` from native IR. Frontends remain token rewrites: Pascal maps
  a literal `else if` prefix (`frontends/pascal.rs:360, 821-825`), and
  Java comments `goto`/label lines out (`frontends/java.rs:28-37`), so
  "no goto" there means "goto hidden", not "goto structured away".

Net: the non-x86 IR path structures ordinary diamonds, else-if chains,
two-block short-circuit conditions, simple assignment/return ternaries
and loop `break`/`continue`; x86 still prints pattern-lifter text plus
textual folds. Complex multi-exit CFGs, equality-dispatch chains and
`for` induction remain labelled goto that the Hex-Rays look avoids.

## 4. Switch / jump tables — Partial (native jump tables, bytecode stubs only)

`src/decompiler/jumptables.rs` (`resolve_jump_table`, wired through
`pattern.rs::resolve_jump_tables`) now reconstructs bounds-checked
native indirect-jump tables (Abs64, Rel32ToTable, RVA) from image bytes;
compare-chain trees and CIL/JVM switches that carry targets remain
unrecovered:

- x86: an indirect `jmp` with no resolved target emits **nothing**
  (the `Jump` arm only prints when `ins.target` is `Some`,
  `pattern.rs:1002-1014`); the generic lifter prints
  `goto <reg>; /* indirect */` (`pattern.rs:2091-2108`). There is no
  detection of the canonical shapes — bounds-checked index,
  `jmp [table + idx*scale]`, or compare-chain/binary-search trees —
  and no jump-table parsing in the loaders.
- CIL: `switch` pops the index and prints
  `switch (<idx>) { /* <op> */ }`, discarding every target
  (`src/decompiler/bytecode/cil.rs:514-521`).
- JVM: `tableswitch`/`lookupswitch` likewise print
  `switch (<key>) { /* … */ }` as a comment-carrying stub
  (`src/formats/java.rs:909-918`).

Hex-Rays reconstructs `switch (x) { case …: … default: … }` from both
jump tables and compare trees; here the construct, the case values and
the default are all unrecovered for native code.

## 5. Loop canonicalisation — Partial (detection real, shapes narrow, x86 off-path)

The analysis half is genuinely implemented in `src/decompiler/cfg.rs`:
block splitting (`build_cfg`, `cfg.rs:76-202`), Cooper dominators
(`cfg.rs:254-322`), back edges (`cfg.rs:342-353`) and natural loops
(`LoopInfo`, `cfg.rs:36-40`, `find_loops`, `cfg.rs:357-393`), all
unit-tested (`cfg.rs:449-643`).

Canonicalisation to source shapes is narrower, in
`plan_loop`/`plan_loops`/`plan_loop_with_body` (`src/decompiler/ir.rs:610-931`,
rendered by `render_cfg_loops`, `ir.rs:1963-2120`):

- Only `while (cond)`, `while (1)` and `do { … } while (cond);` — no
  `for (init; cond; step)`: header conditions, latch increments and
  preheaders are never recognised as induction patterns, so counted
  loops stay `while` at best.
- A loop must be a single-entry natural loop with header = first body
  block, latch = layout-last body block, no external predecessor into
  the body interior, and (for `while`) exactly one exit from the header.
  Several back edges into one header are grouped when the natural loop
  of the layout-latest latch already contains every other back edge;
  their header jumps render as `continue;` for `while` loops (extra
  `do … while` back edges are rejected). Self-loops are rejected
  (`latch == header`). Overlapping (non-laminar) loop ranges keep the
  `goto` form (`ranges_cross`, `ir.rs:626-633`).
- `break;` is emitted only for a loop body with one explicit exit
  target that agrees with the header/latch's implicit exit when one
  exists, whose only predecessors are loop blocks, and which is emitted
  immediately after the loop closes (`compute_break_target`,
  `ir.rs:848-931`). Distinct exits, an exit targeted from outside the
  loop, or a non-adjacent exit keep their `goto`; break/continue
  conversion is skipped in nested loops and `do … while` never turns
  back-edges into `continue`.
- **The x86 output path never reaches this code.** `decompile_via_ir`
  renders x86 via the pattern lifter (`mod.rs:68-82`), whose loops are
  gotos until the canonical text folds (`structure_loops`) run. The IR
  structurer benefits the generic (non-x86) IR render and Raw-text IR
  whose `goto`/`if … goto` lines it re-parses (`normalized_for_cfg`,
  `ir.rs:3412-3480`). This is the cheapest large win available (see
  Next steps P0-1).

## 6. Variable recovery / liveness — Partial (flow-insensitive naming)

The pattern lifter recovers variables by *address*, not by live range:

- Stack slots: prescan maps every `[rbp/rsp ± disp]` (no index) to a
  `vN`/`aN` name in first-seen order (`Slot`, `pattern.rs:29-37`;
  `prescan`, `pattern.rs:611-694`; `slot_key`, `pattern.rs:1676-1688`).
  Declarations print the slot width's type and a `[rbp-Xh]` comment
  (`pattern.rs:1480-1523`, `slot_type`, `pattern.rs:1594-1602`).
  A slot touched by `lea` decays to `char name[N]` with
  `N` = distance to the next slot, else 16 (`pattern.rs:664-671,
  1505-1546`) — the only array recovery, and a crude one.
- Registers: **one `vN` per canonical register for the whole function**
  (`reg_vars`/`reg_var`, `pattern.rs:727-737`). A register reused for
  two unrelated values (very common at `-O1+`) is merged into one
  variable; conversely there is no copy coalescing, no live-range
  splitting, no dead-variable pruning in the printed declarations.
- Liveness *does* exist, twice, but neither drives variable recovery:
  name-level `compute_live_in` in SSA phi placement (`ssa.rs:1620-1673`)
  and the block-local backward scan in `dead_assign_elim`
  (`passes.rs:88-111`), the latter deliberately over-approximate
  (live-out seeded with every use in every other block).
- The IR has no variable objects at all — variables are strings
  (`IrValue::Reg(String)`, `src/decompiler/ir.rs:306`) recovered from Raw text by
  tokenising (`tokens_of_text`, `types.rs:661-709`). DWARF formal
  parameters/locals bind exact stack slots and registers through
  `DwarfFrameInfo` (names, locations, `var_types`), and PDB/STABS names land
  in `debug_locals` (`src/model.rs:197`), but there is still no SSA
  live-range variable recovery feeding those names into a general liveness
  model.

Hex-Rays recovers variables from SSA liveness (each live range becomes
a variable, copies coalesce, dead ranges vanish from declarations);
ours prints every slot/register ever seen, permanently.

## 7. Calling-convention argument recovery — Partial (prototype pass + x86 lifter)

The database *detects* an ABI string at load
(`src/formats/elf.rs:2449`, `src/formats/pe.rs:1827`,
`src/formats/coff.rs:354`, fallback `src/formats/mod.rs:693-694,1825`,
stored in `Database::calling_convention`, `src/model.rs:426`).
`src/signatures/prototypes.rs` now reads it: `conv_for_db`
(`prototypes.rs:90`) maps format/ISA/ABI string to Ms64/SysV64 or an
i386 convention, `conv_for_callee` (`:144`) applies per-signature
`conv=`/MSVC decoration first, and `abi_for` (`:158`) selects the
SysV64/Ms64 or i386 cdecl/stdcall/fastcall/thiscall/pascal call-site
observation model for x86 and `Abi::Rules(abi::rules_for(db))` for
non-x86 ISAs. `src/decompiler/abi.rs` holds the data-driven
`ABI_RULES` table (`:306`, covering x86 SysV/Win64/i386, ARM/AAPCS
hard/soft-float, Windows ARM64, MIPS o32/o64/n32/n64, PPC32/PPC64
ELFv1/v2 and RISC-V 32/64) with `rules_for` (`:417`); it drives format
ABI detection, the generic lifter's argument aliases (`pattern.rs:3820-3861`),
and `prototypes.rs::table_observation` (`:987`) for non-x86 call sites.
The x86 pattern lifter is still largely hard-coded:

- **x86 lifter:** `ARG_REGS = [rdi, rsi, rdx, rcx, r8, r9]` (SysV order,
  `pattern.rs:18`). Its entry scan (`normalize`, `pattern.rs:999-1123`)
  records incoming GP/XMM registers and enables a partial `msvc_like` mode
  when `rcx` is incoming without `rdi`/`rsi` and the frame reserves
  `>=0x20` (shadow space), which reorders `prototype()` to
  `rcx/rdx/r8/r9` (`pattern.rs:2939-2966`). The header still labels every
  prototype `__fastcall` (`pattern.rs:2923-3000`), including SysV/Ms64.
  A memory-base use marks an argument `char*`, and types are
  `char*`/`__int64`/`int` by slot width. `emit_call`
  (`pattern.rs:2089-2120`) collects setup-register expressions from
  `SETUP_REGS` (`pattern.rs:19-21`, includes `xmm0` only), stopping at
  the first register not in `setup_regs`; `xmm_incoming` is recorded but
  not emitted as parameters.
- **Implemented prototype pass (`prototypes.rs`):** `apply`
  (`prototypes.rs:270`, called from `formats::finalize` at
  `src/formats/mod.rs:699`) first applies the 15-entry built-in
  `BUILTIN_PROTOTYPES` catalogue (`libmatch.rs:222-278`) to non-`sub_*`/
  library/imported symbols, then scans direct call sites
  (`call_observation`, `:412`): SysV64 `rdi..r9` + `xmm0..7`
  (`reg_observation`, `:532`), Ms64 `rcx,rdx,r8,r9` + `xmm0..3`, i386
  cdecl/stdcall stack pushes or `[esp+...]` writes (`:619`), fastcall
  `ecx,edx`+stack, thiscall `ecx`+stack (`:690`), Pascal
  `eax,edx,ecx`+stack (`:729`), and non-x86 integer argument registers
  from `abi::rules_for` (`table_observation`, `:987`; load/write-width
  inference, e.g. ARM/AArch64/MIPS/PPC/RISC-V). x86 types are
  `int`/`unsigned int`/`__int64`/`unsigned __int64`/`float`/`double`
  from write width/extension and XMM mnemonics; non-x86 tables infer
  `int`/`__int64` from register/load width (no `fp_arg_regs`/sret/stack
  handling). It requires two agreeing call sites with identical arg
  counts/types (three when downgraded by convention/language mismatch or
  stdcall without a `ret imm`), ignores indirect calls and authoritative
  debug/header prototypes (`is_authoritative_prototype`, `:178`),
  infers `void` return only when all callers ignore the ABI return
  register(s) (`ignores_return_value`, `:1099` x86;
  `ignores_return_value_table`, `:1062` non-x86), and stores the
  prototype in `Function::prototype` + `Database::recovered_prototypes`/
  `recovered_signature_meta` (`:253-258`). `adopt_recovered_prototype`
  (`src/decompiler/mod.rs:3463`) applies the recovered return type and
  convention qualifier to the first pseudocode line during
  `decompile_all_pub`: recovered SysV/SysV64/Ms64/Pascal/Unknown
  conventions drop the lifter's default `__fastcall`, Vectorcall emits
  `__vectorcall`, and cdecl/stdcall/fastcall/thiscall keep their
  qualifiers.
- **Still missing on x86:** stack arguments on x64 (shadow space/stack
  slots), XMM parameters in the lifter's own header, varargs (`al` never
  checked), hidden struct-return/struct-by-value parameters,
  pointer-to-type/array inference, and applying callee prototypes back to
  rewrite call-site argument lists or refine caller locals (caller→callee
  recovery exists; the reverse direction and two-round retype do not).
  The x86 lifter's own header always starts as `__fastcall`, and
  debug/header-authoritative prototypes bypass `recovered_prototypes`, so
  qualifier cleanup applies only where a recovered signature meta exists.
  i386 still rides the x86-64 decoder for lifting; its cdecl/stdcall/
  fastcall/thiscall/pascal recovery is in `prototypes.rs`, while the C++
  frontend only *rewrites text* — `__fastcall`→`__thiscall` and
  `a1`→`this` when the demangled name contains `::`
  (`src/decompiler/frontends/cpp.rs:26-38`) — with no argument shift or
  `this`-typing behind it.
- **Generic ISAs:** `generic_arg_regs` (`pattern.rs:3528`, e.g. AArch64
  `x0–x7`, RISC-V `a0–a7`, MIPS `a0–a3`, PPC `r3–r10`) still drives
  register/value handling, and `generic_lift` calls
  `generic_abi_arg_aliases` (`pattern.rs:3820-3861`) over
  `src/decompiler/abi.rs::rules_for` to emit `int f(a1, ..., aN)` from
  entry-visible ABI registers (`pattern.rs:3931-3946`). `prototypes.rs`
  now also recovers callee prototypes from non-x86 call sites through the
  same ABI rules (`table_observation`), but only integer argument/return
  registers and load widths are observed (`fp_arg_regs`, sret register
  shifting, stack arguments and float types are not modelled); the
  generic header itself stays untyped `int f(a1..aN)` and the IR renderer
  headers remain `int f()` (`ir.rs:535,789`).
- **Interprocedural status:** caller→callee prototype recovery exists in
  `prototypes.rs` (above), across all functions in the database, for x86
  conventions and non-x86 ABI table rules; there is no reverse
  propagation from callee prototypes into call-site argument expressions
  or caller locals, and pattern-lifter return typing is still the
  `returns_value`/`used_64bit_regs` heuristic, with `prototypes.rs`
  overriding to `void` only on the all-callers-ignore-return evidence.

## 8. STL / RTTI propagation — Partial (bounded propagation, no STL)

RTTI *recovery* is one of the stronger parts of the tree:

- Itanium: `_ZTI/_ZTV/_ZTS` → class `LocalType`s with `_vptr` plus one
  `void*` field per vtable slot (capped at 64), `vtable:<Class>+0x…`
  markers on functions (`src/disassembly/rtti/mod.rs:1-58`). `__vmi_class_type_info`
  (multiple/virtual bases) is explicitly not decoded (`rtti.rs:33-35`).
- MSVC: TypeDescriptors + COL→vftable links → `LocalType` slot fields
  (`src/disassembly/rtti/msvc.rs:1-64`). No base-class walk (RTTI 1/2/3 not
  recovered, `rtti_msvc.rs:43-45`); names are not `undname`-decoded —
  templates stay encoded (`?$vector@…`, `rtti_msvc.rs:58-60`).
- Delphi: VMT class names/sizes/parents/virtuals, plus published
  `vmtFieldTable` offsets/names, `vmtMethodTable` code addresses/names,
  `vmtDynamicTable` counts, `vmtTypeInfo` names, `vmt__<Class>` anchor
  symbols and `Class.Method` renames of placeholder functions
  (`src/disassembly/rtti/delphi.rs`); field types and method signatures are
  not resolved. Text DFM PE resources emit `[DFM]` load messages.
- All three are applied at load (`src/formats/mod.rs:261-267`) into
  `Database::local_types: Vec<LocalType>` (`src/model.rs:179-184,230`),
  shown in the Data Type Manager pane and saved in projects.

`rtti::propagate::apply` (`src/disassembly/rtti/propagate.rs`, run after
the recovery passes in `formats::finalize`) adds bounded propagation:

- Unnamed vtable/vftable/VMT slot targets are renamed
  `<Class>::method_<N>` (existing symbols and published `Class.Method`
  names are kept); explicit dispatch sites get the same `method_name`,
  and Itanium `slot<N>_<label>` field labels follow the rename.
- Each recovered vtable/vftable/VMT gets a `<Class>_vtable` `LocalType`
  whose method fields are `void (*)(<Class> *)` at the recovered
  offsets (Itanium header fields, MSVC slot offsets, Delphi anchor or
  FPC header offsets; capped at 64 fields). The class `_vptr`/`_vmt`
  field is typed `<Class>_vtable *`, and `Database::data_types` binds the
  vtable address to the recovered type.
- `apply_header_fidelity` uses proven RTTI method markers (`vtable:`,
  `vftable:`, `delphi-method:`, `fpc-method:`) to type the implicit first
  argument `Class *this` in the header/prototype and rename the lifter's
  `aN` to `this`; member rewrites then use the class `LocalType` on exact
  offsets. `rtti_call_arg_types` / `rtti_call_arg_types_from_lines`
  type simple call arguments at direct calls to recovered vtable targets,
  and at indirect calls whose slot resolves to a unique recovered class
  (narrowed by the enclosing function's RTTI class context when present).

Honest residuals: `types::infer_types` still does not consume
`local_types` as a full type system; receivers of indirect calls remain
untyped whenever the slot/class is ambiguous or not provable, and no
call is rewritten into `obj->method(args)` (virtual calls stay indirect
text with `vtable:Class+offset` annotations where the C++ frontend can
match a unique site). Method-slot signatures/returns are not recovered
(function-pointer fields carry only the provable `Class *` receiver).
`CppBackend` still has no STL/MSVC-layout type recovery.

STL recognition does not exist in any form: no `std::string`/`vector`/
`map` layout templates. LibMatch-style (FLIRT-compatible format) signatures
now carry optional `proto=`/`decl=`/`header=`/`lang=`/`conv=` fields
(`src/signatures/libmatch.rs:1-44`, parsed at `:363-443`), with a
20-pattern/9-name built-in `signatures/flirt.siglist` plus 15
`BUILTIN_PROTOTYPES` (`libmatch.rs:222-274`). `libmatch::apply`
(`:488-579`) sets `Function::library` on a match and applies prototype
and `lang`/`conv` metadata to matched `sub_*` functions unless an
authoritative debug/header prototype wins (a header appears in the match
log line); for `sub_*` it skips a signature whose name is already used
by another function, and for already-named functions an exact-name match
wins over an earlier alias. `prototypes.rs` adds call-site prototype
recovery and the built-in catalogue (see §7). They still do not propagate types into
caller/call expressions or synthesize container layouts. Demangling
(`src/symbols/demangle/`) supplies names, which the C++/Rust/Go
frontends print in headers, but no container/iterator typing follows.

## 9. Inlined-function recognition — Partial (DWARF metadata only)

- DWARF `DW_TAG_inlined_subroutine` DIEs are parsed
  (`src/symbols/dwarf.rs:497-511`; locals inside an inlined body are
  deliberately not attached to the outer function, `dwarf.rs:503`).
- On load they become: a `[DWARF] inlined <name> @ … inside <fn>` string
  pushed into the outer function's `debug_locals` (i.e. a log line in
  the locals pane), plus — when the range is real and new — a synthetic
  empty `Function` entry with no instructions
  (`src/symbols/mod.rs:69-123`).
- The lifter never sees them: no pseudocode comment/frame at the inline
  point, no expansion of the inlined body as a call, no parameter
  binding, and the synthetic function decompiles to nothing.
- Without DWARF there is no recognition at all: no body-pattern
  matching against known inlinable functions (LibMatch matches only at
  function starts, `libmatch.rs:12-15`), which is the common case for
  stripped `-O2` binaries where Hex-Rays shows inlined calls.

## 10. Optimisation passes — Partial (two block-local passes)

`src/decompiler/passes.rs` is explicit about its ceiling
(`passes.rs:1-7`): "deliberately conservative and block-local. No facts
are propagated across basic-block boundaries."

- `const_fold` (`passes.rs:33-73`): tracks known `i64` register values
  within one block; folds whole-string `<int> <op> <int>` expressions
  and fully-constant `IrExpr` trees (`eval_ir_expr`,
  `passes.rs:269-326`); a call clears the whole known map
  (`passes.rs:55-60`).
- `dead_assign_elim` (`passes.rs:92-188`): backward block-local scan;
  only plain `Assign`-to-register is removed; live-out is seeded with
  every register used in any other block (over-approximate,
  `passes.rs:88-111`).
- `run_to_fixpoint` / `run_default_passes` (`passes.rs:206-232`):
  alternate the two until a `Debug`-hash fingerprint stops changing
  (≤10 iterations). Unit-tested (`passes.rs:723-891`).

Missing versus Hex-Rays' global optimisations: copy propagation in IR
(not modelled as a pass), CSE, algebraic simplification beyond
constant operands, dead-store elimination, jump threading/block
merging, phi elimination/simplification, loop-invariant motion — and
**everything on SSA** (SSA has no passes; it is not even the IR the
passes run on). The pattern lifter does its own ad-hoc intra-sequence
folding instead (`reg_expr` symbolic substitution, `xor eax,eax`→`0`,
call-result deferral in `call_result_used_next`, `pattern.rs:1108-1132`),
which is flow-linear and stops helping exactly where control merges.

Reachability caveat (same as §5): `run_default_passes` runs inside
`decompile_ir` (`mod.rs:48`), but x86 pseudocode bypasses that IR, so
passes currently affect only the SSA dump, non-x86 rendering, and the
type-inference input — not the printed x86 pseudocode.

## Cross-cutting notes

- **Frontends are flavours, not decompilers.** All eight language
  frontends token-rewrite `canonical_lines`
  (`frontends/mod.rs`, each `decompile()` head). They inherit every
  gap above and add none of: real `this` typing (C++), exception
  regions, or target-language control constructs beyond text mapping.
- **Floating point / vectors:** `types.rs` now infers scalar `float`/`double`
  variables and return values from typed IR and x86 SSE scalar, AArch64
  scalar FP and RISC-V F/D instructions (`tests/types_fp_lib.rs`); the
  lifters feed it typed IR (x86 compares use a raw typing hint) and x86
  declaration lines for inferred floats keep their trailing comments when
  retyped. Residuals: packed/vector SIMD, x87, half precision and
  `float*`/`double*` pointer types are not modelled; x86 prototype recovery
  separately infers `float`/`double` call-site parameters from XMM writes
  (`prototypes.rs`), non-x86 table observation still does not read
  `fp_arg_regs`, and the x86 lifter's own header still lists only GP args
  (`SETUP_REGS` has `xmm0` only, `pattern.rs`); `IrType` has scalar
  `F32/F64` only and the evidence stays flow-insensitive.
- **Exceptions:** SEH/unwind metadata is recovered at load
  (`src/disassembly/seh.rs`, `docs/SEH_UNWINDING.md`) but never rendered as
  `try/catch` regions in pseudocode.

## Next steps (prioritised)

### P0 — make the existing machinery reach the output

1. **Route x86 pseudocode through the IR structurer (biggest win per
   line).** Either make `decompile_via_ir` render x86 from IR
   (`mod.rs:57-84`), or — less disruptive — have `pattern::lift_ir`
   emit real blocks (split at labels/branches instead of one Raw block,
   `pattern.rs:93-101`) so `ir::render_function`'s loop structuring and
   `passes` apply to x86 too. Unblocks §5, §10 for the main ISA.
2. **Native switch/jump-table recovery.** Detect (a) index-bounds +
   `jmp [table+idx*scale]`, (b) compare-chain trees, in the pattern
   lifter and IR lifters; parse the table from the loader's bytes;
   emit a structured `switch` (new `IrStmt::Switch` or structured
   branch tree). Fix the CIL/JVM stubs to carry targets meanwhile
   (`cil.rs:514-521`, `formats/java.rs:909-918`). Addresses §4.
3. **Calling-convention/prototype engine — partially landed.**
   `src/signatures/prototypes.rs` does per-callee convention selection
   (`conv_for_db` :90, `abi_for` :158), scans direct call sites for x86
   GP/XMM/stack evidence (`:412-732`) and non-x86 ABI-table integer
   register/load evidence (`table_observation` :987), and records
   prototypes (`apply` :270, called at `src/formats/mod.rs:699`; rendered
   via `adopt_recovered_prototype` at `src/decompiler/mod.rs:3463`).
   Remaining: extend non-x86 observation to `fp_arg_regs`/sret/stack
   arguments; add stack-argument/shadow-space handling on x64, varargs
   (`al` for SysV), hidden struct-return/struct-by-value, pointer params;
   make the x86 lifter's own header stop defaulting to `__fastcall`
   (`pattern.rs:2923-3000`); and apply callee prototypes back to call-site
   arguments/refine callers (two-round). Addresses §7.
4. **Variable recovery from SSA liveness.** Build live intervals from
   `compute_live_in`/CFG (`ssa.rs:1620-1673`, `cfg.rs`), split
   `reg_vars` per interval instead of per register
   (`pattern.rs:727-737`), coalesce copies, and drop dead ranges from
   declarations (`pattern.rs:1480-1523`). Addresses §6 and improves
   everything downstream.

### P1 — deepen the core

5. **Wire types through SSA.** Replace `SsaExpr::Op(String)` with
   `BinOp` + `IrType` sizes (`ssa.rs:63-79` vs `ir.rs:83-153`), add
   call-clobber definitions per CC (retiring the `rax`-only limitation,
   `ssa.rs:31-32`), and give stack slots a simple memory-versioning so
   constant/dead-store passes can see through them. Prerequisite for
   real global passes.
6. **Global optimisation passes on IR/SSA** (using `cfg.rs`
   dominators): copy propagation, CSE, SSA-based SCCP-lite, dead-store
   elimination, jump threading. Replace the block-local ceiling in
   `passes.rs:1-7`; keep the fixpoint driver (`passes.rs:206-232`).
7. **Type-lattice upgrade — float evidence landed.** `types.rs` now has
   `float`/`double` and scalar FP instruction/typed-IR evidence (see §2);
   remaining: pointer-to-type, FP pointer types and vector/x87 types, extend
   the partial DWARF DIE type consumption (currently `var_types` priors and
   exact-offset member rewrites) and PDB TPI layouts
   (`symbols/dwarf.rs`, `symbols/pdb.rs`) into a full C type lattice; type
   indexed accesses off known bases (`p[i]`, `obj->field+off`) instead of
   scalar-only evidence.
8. **Structurer completion — partially landed.** The IR renderer now
   covers contiguous `if`/`else`/`else-if` diamonds, two-block
   short-circuit `&&`/`||`, simple assignment/return ternaries, and
   natural-loop `break`/`continue` (`ir.rs:581-606,1963-2120,2642-3390`).
   Remaining: `IrExpr::Select`/`cmov` lowering into ternary where the
   diamond spans multiple blocks or side-effecting expressions; `for`
   recognition (init/cond/step induction); equality-dispatch chains
   currently left to the switch planner/`goto`; nested-loop and
   multi-block-arm `break`/`continue`; and `try/catch` from SEH ranges.

### P2 — library/type propagation and polish

9. **RTTI → pseudocode propagation (partially landed).** Recovery now
   propagates method names, `<Class>_vtable` types/globals, typed `this`
   on RTTI-proven methods and `Class *` on provable call arguments
   (`rtti::propagate`, `apply_header_fidelity`, `rtti_call_arg_types`).
   Remaining: feed `db.local_types` into `infer_types` for general
   pointer-to-class typing, render vtable slots as named virtual calls
   `obj->method(args)` where receiver type is provable, and finish the
   recovery tails: `__vmi` multi/virtual bases (`rtti.rs:33-35`), MSVC
   RTTI 1/2/3 base walk + `undname` decoding (`rtti_msvc.rs:43-60`),
   Delphi field types from `vmtFieldTable.TypeIndex` (`src/disassembly/rtti/delphi.rs`).
10. **STL/library types via signatures.** The `.siglist` format now
    carries `proto=`/`decl=`/`header=`/`lang=`/`conv=`
    (`libmatch.rs:1-44,363-443`) with a 20-pattern/9-name built-in and 15
    `BUILTIN_PROTOTYPES` plus call-site prototypes in `prototypes.rs` (see
    §7/§8). `libmatch::apply` (`:488-579`) also resolves duplicate-name
    collisions (skip already-used names for `sub_*`, exact-name match for
    named functions). Still add an optional `type=` (a `LocalType` name), seed known
    layouts (`std::string`, `vector`, `map` nodes) as `LocalType`s, and
    apply them at matching call sites/dereferences — the LibMatch analogue
    of Hex-Rays' type libraries.
11. **Inline recognition without DWARF.** Match function bodies against
    LibMatch/library patterns at interior addresses (not just starts,
    `libmatch.rs:12-15`); render DWARF inlines in pseudocode (comment
    frame at minimum, expanded call-like form ideally) instead of a
    `debug_locals` log string (`symbols/mod.rs:77-93`).
12. **Float/vector and exception rendering.** `xmm` argument/return
    typing in the CC engine (P0-3), packed-vector/x87/half and FP pointer
    types beyond scalar `types.rs` evidence (P1-7), and `try/catch` folding
    from `seh.rs` ranges in the structurer (P1-8).

## Evidence index (files checked)

| Area | Primary files |
|---|---|
| Microcode / SSA | `src/decompiler/microcode.rs`, `src/decompiler/ssa.rs` (header contract 1–37, `construct_ssa` 2009–2050), `src/decompiler/pattern.rs:1-9,54-102` |
| Types | `src/decompiler/types.rs` (scalar/float evidence, call-site/signature inference), `tests/types_fp_lib.rs`, `src/decompiler/type_recovery.rs`, `src/decompiler/ir.rs:18-81`, `src/decompiler/mod.rs` (`apply_recovered_types`), `src/symbols/{dwarf,pdb}.rs` |
| Structuring | `src/decompiler/pattern.rs:937-1048`, `src/decompiler/ir.rs:581-606,1963-2120,2642-3390,3412-3480`, `src/decompiler/mod.rs` (`structure_loops`/`improve_originality`), `src/decompiler/frontends/*.rs` |
| Switch | `src/decompiler/jumptables.rs`, `src/decompiler/pattern.rs:1002-1014,2091-2127`, `src/decompiler/bytecode/cil.rs:514-521`, `src/formats/java.rs:909-918` |
| Loops / CFG | `src/decompiler/cfg.rs:76-393`, `src/decompiler/ir.rs:610-931,1963-2120` |
| Variables / liveness | `src/decompiler/pattern.rs:611-755,1480-1546`, `src/decompiler/ssa.rs:1620-1673`, `src/decompiler/passes.rs:75-188` |
| Calling conventions | `src/signatures/prototypes.rs:1-50,90-170,253-411,412-756,766-1133`, `src/decompiler/abi.rs:29-313,306,417-531`, `src/signatures/libmatch.rs:205-284,363-443,488-593`, `src/decompiler/pattern.rs:16-21,999-1123,1491-1499,2089-2120,2923-3000,3528-3560,3820-3946`, `src/decompiler/mod.rs:3463`, `src/formats/{elf,pe,coff,mod}.rs` (detection), `src/formats/mod.rs:699` (prototypes::apply), `src/decompiler/frontends/cpp.rs:26-38` |
| STL / RTTI | `src/disassembly/rtti/mod.rs:1-58`, `src/disassembly/rtti/msvc.rs:1-64`, `src/disassembly/rtti/delphi.rs:57-96`, `src/model.rs:179-184`, `src/signatures/libmatch.rs:1-44,222-274,488-579` |
| Inlined functions | `src/symbols/dwarf.rs:497-511`, `src/symbols/mod.rs:69-123` |
| Optimisation passes | `src/decompiler/passes.rs:1-7,33-232`, `src/decompiler/mod.rs:48,57-84` |

## Measured baseline (2026-12-30)

One measured dump, against the checklist above. Method: `--dump-pseudocode`
on `/tmp/opencode/sample` (ELF x86-64 PIE, `debug_info`, not stripped;
source is `helper`/`check_license`/`main`, no loops or switch), from the
then-current `target/debug/decompilation-craft` binary, no rebuild. Pseudo
lines are those between `=== name @ addr ===` and `; listing`. Caveat: the
source tree drifted during the audit (after the binary's mtime), so the
counts are the binary's; file/line references in the audit are
approximations to re-verify before fixing.

| Metric | All emitted functions | User functions only (`helper` + `check_license` + `main`) |
|---|---|---|
| Functions emitted | 25 (ground truth: 10 symtab `T`/`t` + 4 PLT stubs) | 3 named |
| Pseudo lines | 187 incl. prototypes/braces/blanks; 111 non-blank, non-brace code lines | 33 |
| `goto` | 17 | 4 |
| `LABEL_` occurrences | 24 (17 goto operands + 7 label-definition lines) | 7 |
| `/* … */` fallback comments | 2 lines (`sete` in `helper`, `hlt` in `_start`) | 1 |
| `unk_` occurrences | 0 | 0 |
| `sub_*` occurrences | 27; 15 of 25 functions generically named `sub_<hex>` | 6 |
| Empty-body functions | 4 (the PLT stubs `sub_1060/1070/1080/1090`) | 0 |
| Dead lines after `return`/`goto` | 17 | — |

So the shape of §3/§4 holds in measurement: 12 `if`s (forward blocks) but
0 `else`/`while`/`for`/`do`/`switch`/`case`/`default`/`break`/`continue`/
ternary/`&&`/`||`. The sample has no loops or switch, so those zeros are
correct here, not regressions. `unk_` = 0 is **not** a quality signal:
unresolved references degrade to `""` instead (24 occurrences on 11 lines,
all in `_init`/`_start`/tm-clone/destructor startup functions), where
Hex-Rays prints `unk_<addr>` or a named data reference.

**Fragmentation finding (the largest distortion in the counts above).**
Function discovery mints a `sub_XXXX` for every direct call/jump target not
already a function, so intra-function jump targets inside `check_license`
(`11DC`, `11E3`) and `main` (`122A`, `1270`, `1284`), plus `1016` in
`_init`, and the PLT stubs all became overlapping functions swept to the
next `ret`/`leave`: 15 of 25 emitted functions are spurious, bodies
overlap/duplicate their parents (the expected-string check and `main`'s
tail appear in both parent and fragment), and tails bleed into listings.
All 12 PLT call sites print as `sub_*` (puts/strlen/strcmp/__cxa_finalize
unnamed), and `helper()` appears twice in `check_license` with 0 arguments
— the `setcc` comparison in `helper` itself fell to the `/*` fallback, so
`strcmp(a1,a2)==0` was lost, not just untyped.

Subsequent fixes landing since this baseline (counts above predate them;
re-measure with the same sample/dump method before updating the table):

- **Discover fragmentation fix** — function boundaries: call targets vs
  intra-function jump targets, symtab ends, PLT thunks named from imports.
- **setcc / call-args in flight** — `set*` handling in the x86 text lifter
  and per-callsite argument recovery (no break-on-first-unset-register,
  no duplicated/spurious arguments), with PLT callee naming.
- **Switch recovery** — native jump-table/compare-chain recovery (§4).
- **Expr-prop** — expression/copy propagation beyond the block-local passes
  (§10), so duplicated computations (e.g. `strlen` twice on one line in
  `main`) and dead lines are not printed verbatim.
