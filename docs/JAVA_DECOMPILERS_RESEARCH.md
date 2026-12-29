# Java decompiler research (`gh` evidence) and applied technique

Provenance: every repository fact below came from `gh api` / `gh search repos`
on 2027-01-01 (UTC), and every source role from
`gh api repos/<owner>/<repo>/contents/<path>` (base64 decoded) or
`gh api -X GET search/code`. Nothing here is based on memory alone.

## 1. Repository provenance (`gh api repos/<repo>` / `releases/latest` / `commits?per_page=1`)

| Repo | Stars | Lang | Latest commit (date, sha) | Latest release | Note |
| --- | ---: | --- | --- | --- | --- |
| `leibnitz27/cfr` | 2781 | Java | `c4145259dfcd` 2026-06-04 "Don't lose intermediate record in switch (still messy!)" | `0.152` (2021-12-11) | `gh api ...` OK |
| `JetBrains/intellij-community` | 20841 | Kotlin | pushed 2027-01-01 | — | original Fernflower home; no source file read here |
| `fernflower/fernflower` | — | — | HTTP 404 | — | `gh api` returned `{"message":"Not Found"}` |
| `Vineflower/vineflower` | 2547 | Java | `b8273988af85` 2026-04-29 "Release 1.12.0 (#566)" | `1.12.0` (2026-04-29) | active Fernflower fork; `ARCHITECTURE.md` read |
| `mstrobel/procyon` | 1231 | Java | `fa38a90eb74d` 2026-11-16 | `v0.6.0` (2022-02-21) | metadata only |
| `skylot/jadx` | 52568 | Java | `28f4801ce75c` 2027-01-01 | `v1.5.7` (2026-11-18) | DEX-to-Java; IR/SSA/region passes read |
| `Storyyeller/Krakatau` | 2271 | Rust | `b2362f6296e1` 2026-12-01 | no releases | metadata only |
| `java-decompiler/jd-gui` | 15242 | Java | `b3c1ced04e57` 2019-12-25 | `v1.6.6` (2019-12-25) | metadata only |

### Source paths read via `gh api repos/<owner>/<repo>/contents/<path>`

**CFR (`leibnitz27/cfr`)**

| Path | Role (one line) |
| --- | --- |
| `src/org/benf/cfr/reader/bytecode/CodeAnalyser.java` | Drives op01→op02→op03→op04 passes, exception/catch rewriting (`identifyCatchBlocks`, `combineTryCatchBlocks`, `extendTryBlocks`) and recovery options. |
| `src/org/benf/cfr/reader/bytecode/analysis/opgraph/Op04StructuredStatement.java` | Turns the op03 graph into a structured statement tree (if/loop/switch/try). |
| `src/org/benf/cfr/reader/bytecode/analysis/structured/StructuredStatement.java` | Common interface for structured statements/expressions emitted to the dumper. |
| `src/org/benf/cfr/reader/bytecode/analysis/parse/statement/IfStatement.java` | Parsed conditional with negation and branch targets. |
| `src/org/benf/cfr/reader/bytecode/analysis/parse/expression/BooleanOperation.java` | `getDemorganApplied(amNegating)` (line 126) and `getRightDeep()` (line 131) normalize boolean trees. |
| `src/org/benf/cfr/reader/bytecode/analysis/parse/utils/ConditionalUtils.java` | Picks De Morgan form by AST size (`getDemorganApplied(false)`, lines 12-24). |
| `src/org/benf/cfr/reader/bytecode/analysis/parse/rewriters/ConditionalSimplifyingRewriter.java` | Applies `ConditionalUtils.simplify` to every conditional/ternary expression. |
| `src/org/benf/cfr/reader/bytecode/analysis/opgraph/op3rewriters/ConditionalSimplifier.java` | Simplifies conditions and folds `if (A) return true; return false;` into `return A;` (`replaceEclipseReturn`, line 55). |
| `src/org/benf/cfr/reader/bytecode/analysis/opgraph/op3rewriters/ConditionalRewriter.java` | Identifies non-jumping/trivial/simple ifs and ternaries from the op03 graph. |
| `src/org/benf/cfr/reader/entities/exceptions/ExceptionTableEntry.java` | JVM exception-table entry model (start/end/handler/catch type). |
| `src/org/benf/cfr/reader/entities/exceptions/ExceptionAggregator.java` | Aggregates exception-table intervals into try/catch groups. |
| `src/org/benf/cfr/reader/bytecode/opcode/OperationFactoryConditionalJump.java` | Decodes conditional jump with two successor offsets (fallthrough + branch). |

`gh api -X GET search/code -f q='ExceptionTableEntry repo:leibnitz27/cfr'` → 8 hits
(`ExceptionTableEntry.java`, `AttributeCode.java`, `ExceptionGroup.java`,
`IntervalOverlapper.java`, `ExceptionAggregator.java`,
`ClosedIdxExceptionEntry.java`, `CodeAnalyser.java`, `FinallyGraphHelper.java`).

**Vineflower (`Vineflower/vineflower`)**

| Path | Role (one line) |
| --- | --- |
| `ARCHITECTURE.md` | Documents bytecode read → CFG → `DomHelper`/postdominator statement graph → `ExprProcessor`/SSA/SSAU `StackVarsProcessor` → `MethodProcessor.codeToJava` → `ClassWriter` (lines 10-122). |
| `src/org/jetbrains/java/decompiler/api/Decompiler.java` | Public builder around the `Fernflower` engine. |
| `src/org/jetbrains/java/decompiler/modules/decompiler/IfHelper.java` | `mergeAllIfs`, `collapseIfIf/Else`, `ifElseChainDenesting`, `reorderIf` (branch swap + condition negation, lines 584/688), `prettifyIfs`. |
| `src/org/jetbrains/java/decompiler/modules/decompiler/stats/IfStatement.java` | `negated` flag: constructor picks the postdominator and inverts edges (lines 64-128); `initExprents` calls `IfExprent.negateIf()` (line 278). |
| `src/org/jetbrains/java/decompiler/modules/decompiler/TryHelper.java` | `enhanceTryStats`, `makeTryWithResourcesRec`, `mergeTrys` over `CatchStatement`/`CatchAllStatement`. |

Tree listings (`git/trees/master?recursive=1`) also located `DomHelper.java`, `Statement.java`,
`SwitchStatement.java`, `CatchStatement.java`, `CatchAllStatement.java`,
`TryWithResourcesProcessor.java`, `FinallyProcessor.java`, `GenericsProcessor.java`,
`IfPatternMatchProcessor.java`, `SwitchPatternMatchProcessor.java`, `VarTypeProcessor.java`
(paths listed, contents not read). `gh api search/code -f q='Structuring repo:Vineflower/vineflower'`
→ 2 hits (`ARCHITECTURE.md`, Kotlin test), confirming the structuring pass is `DomHelper` + `IfHelper`.

**JADX (`skylot/jadx`)**

| Path | Role (one line) |
| --- | --- |
| `jadx-core/src/main/java/jadx/core/dex/visitors/regions/maker/RegionMaker.java` | Recursive region builder dispatching loops, `IF`, `SWITCH`, `MONITOR_ENTER` to specialised makers (lines 81-134). |
| `jadx-core/src/main/java/jadx/core/dex/visitors/ssa/SSATransform.java` | `placePhi` via dominance frontier + liveness (lines 67-95), `renameVariables` (line 123), `fixPhiWithSameArgs` / `inlinePhiInsn` (lines 301-473). |
| `jadx-core/src/main/java/jadx/core/dex/visitors/regions/ProcessTryCatchRegions.java` | Extracts blocks dominated by a try splitter into a `TryCatchRegion`, avoiding handler paths (lines 27-130). |

`gh api -X GET search/code -f q='RegionMaker repo:skylot/jadx'` → 14 hits
(incl. `IfRegionMaker.java`, `LoopRegionMaker.java`, `SwitchRegionMaker.java`,
`ExcHandlersRegionMaker.java`, `SynchronizedRegionMaker.java`,
`SwitchOverStringVisitor.java`); tree listing also located `BlockProcessor.java`,
`BlockSplitter.java`, `DominatorTree.java`, `PostDominatorTree.java`,
`LiveVarAnalysis.java`, `TypeInferenceVisitor.java`, `TypeCompare.java`, `SSAVar.java`
(paths listed, contents not read).

## 2. Pipeline comparison

| Stage | CFR | Vineflower / Fernflower | JADX | Ours |
| --- | --- | --- | --- | --- |
| Classfile/DEX → IR | `CodeAnalyser` op01 (`JVMInstr`) → op02 → op03 `Op03SimpleStatement` with SSA identifiers | `StructMethod#parseBytecode` → `ControlFlowGraph` basic blocks | DEX instructions → `BlockSplitter` / `BlockProcessor` basic blocks | `src/formats/java.rs` stack-simulating lifter → `func.pseudo` |
| Control-flow / SSA | op03 graph, `assignSSAIdentifiers`, `ConditionalRewriter`, `removeDeadConditionals` | `SSAConstructorSparseEx` (identity SSA) then `SSAU` (usage SSA) for `StackVarsProcessor` | `DominatorTree` → `SSATransform.placePhi` + rename + phi elimination | `decompile_via_ir` builds IR for type inference; `canonical_lines` does textual loop/if folding (`structure_loops`, `fold_single_exit_if`) |
| Structuring | `Op04StructuredStatement` tree with `BlockIdentifier` ranges | `DomHelper` + postdominators produce `IfStatement`/`DoStatement`/`SwitchStatement`/`CatchStatement` | `RegionMaker` + `IfRegionMaker`/`LoopRegionMaker`/`SwitchRegionMaker`/`ExcHandlersRegionMaker` | flat `PseudoLine` list with `label_N:` and `goto`; pattern/switch reconstruction in frontend |
| Type inference / locals | `TypeHintRecovery` + typed LValues | `VarTypeProcessor`, `StackVarsProcessor` inlining | `TypeInferenceVisitor` + `TypeCompare` + `FixTypesVisitor` | `types::infer_types` retypes simple declarations only |
| Expression simplify | `ConditionalUtils.simplify` (De Morgan + right-deep), `ConditionalSimplifyingRewriter`, `replaceEclipseReturn` | `SimplifyExprentsHelper`, `IfHelper.reorderIf`/`prettifyIfs`, `IfExprent.negateIf` | `PostProcessRegions`, `SwitchOverStringVisitor`, `TypeInference` | `java_style` token rewrite; `reconstruct_patterns` (instanceof/record/guards); `expand_switches` |
| Pretty-print | `ClassFile`/`Dumper` | `ClassWriter.toJava` | `ClassGen` + `Region.toJava` | `JavaBackend` → `frontends::java::decompile` |

Passes most responsible for readable output upstream:
- Switches: Vineflower `SwitchHelper` + `SwitchPatternMatchProcessor`, JADX `SwitchRegionMaker`/`SwitchBreakVisitor`, CFR `Op04StructuredStatement` + pattern-switch desugaring (`removePatternSwitchSugar` in `CodeAnalyser.java:549`).
- try/catch/finally: CFR `ExceptionAggregator` + `identifyCatchBlocks`/`combineTryCatchBlocks`, Vineflower `CatchStatement`/`FinallyProcessor`/`TryHelper`, JADX `ProcessTryCatchRegions` + `AttachTryCatchVisitor`.
- Generics/lambdas: Vineflower `GenericsProcessor`, `CondyHelper`, `ConcatenationHelper`; CFR ClassFile signature parsing; JADX `TypeInferenceVisitor` + `ProcessAnonymous`.
- Boolean conditions: CFR `ConditionalUtils.simplify`/`BooleanOperation.getDemorganApplied`, Vineflower `IfHelper.mergeIfs`/`reorderIf`/`IfStatement.negated`.

## 3. What we already do (inventory with `file:line`)

- `src/formats/java.rs:916-921` — accepts class-file major version ≤ 69 (Java 25) with preview minor 65535; `docs/RETDEC_SNOWMAN.md:295` records format registry design.
- `src/formats/java.rs:552-601`, `631-665`, `602-630`, `704-763` — `BootstrapMethods`, `Record`, `PermittedSubclasses` (sealed), `InnerClasses`.
- `src/formats/java.rs:1267-1888` — stack-simulating lifter: conditional jumps 1578-1638, `tableswitch`/`lookupswitch` placeholder 1658-1666, `invokedynamic` 1727-1765.
- `src/formats/java.rs:1878-1885`, `1901-1907`, `2098-2103` — exception-table tail comments `// try [s..e) catch(T) -> h`, handler `catch: T (try s..e)` instruction comments, and load messages.
- `src/formats/java.rs:2150-2280` — DEFLATED ZIP/jar entry inflation with zip-bomb guard.
- `src/decompiler/frontends/java.rs:6-11` — pipeline: `canonical_lines` → `java_style` → `reconstruct_patterns` → `expand_switches` → `reconstruct_try_catch`.
- `src/decompiler/frontends/java.rs:19-145` — switch expansion from decoded operands plus `placeholder_cases` fallback.
- `src/decompiler/frontends/java.rs:147-183`, `537-629`, `631-689`, `691-743` — Java 21+ pattern matching: type-pattern `instanceof`, type switches, guarded `when` patterns, record patterns from `Database::local_types`.
- `src/formats/java.rs:1168-1255` — `java_style` type/name normalisation (`aN`→`paramN`, `vN`→`varN`, `sub_`→`method_`).
- `src/formats/java.rs:800-1170`, `1350-1660`, `2438-2630` — `Signature` attribute (JVMS §4.7.9) on class/field/method attribute tables, JVMS §4.7.9.1 signature grammar parser (type variables, bounds, type arguments, wildcards, arrays, nested `Outer.Inner`, throws), rendered Java types in method headers, `[java] class Signature`/`[java] Field` load-message listing, and `Database::java_method_signatures` keyed by method address.
- `src/decompiler/frontends/java.rs:6-35` — `apply_generic_signature` restores the rendered generic header after `java_style` retokenization.

### Top feasible improvements we did NOT have

1. **Exception-table region rendering** (implemented here): CFR `ExceptionAggregator.java` / `ExceptionTableEntry.java`, Vineflower `TryHelper.java`/`CatchStatement.java`, JADX `ProcessTryCatchRegions.java`. We already decode the exception table and emit its data in comments; rendering `try { ... } catch (...) { ... }` needs no JVM loader rewrite.
2. **Branch-chain → `&&`/`||` + De Morgan normalisation** (not implemented): Vineflower `IfHelper.mergeIfs`/`reorderIf` + `IfStatement.negated`, CFR `ConditionalUtils.simplify` / `BooleanOperation.getDemorganApplied`. `canonical_lines` has `fold_single_exit_if` + `negate_cond`, but `negate_cond` wraps `&&`/`||` in `!()` without applying De Morgan, and Java boolean short-circuits are still separate `if` lines.
3. **SSA phi placement/elimination for branch-merged locals** (not implemented): JADX `SSATransform.placePhi`/`fixPhiWithSameArgs` + `LiveVarAnalysis`. This would require real basic blocks/dominance frontiers; our frontend works on flat `canonical_lines` with `label_N:` lines, so it does not fit without rewriting the IR path. Generic `Signature`-attribute reconstruction (Vineflower `GenericsProcessor.java`) was also a gap here and is now implemented in §5.

## 4. Improvement implemented: try/catch region reconstruction

Provenance: grouping `[start, end) -> handler` entries (incl. multi-catch on a shared handler pc)
follows CFR `ExceptionAggregator.java` + `ExceptionTableEntry.java`; wrapping the dominated
body in a try region follows JADX `ProcessTryCatchRegions.java:69-118`; `catch`/`finally`
statement rendering follows Vineflower `TryHelper.java` and `stats/CatchStatement.java`.

Implementation: `src/decompiler/frontends/java.rs:895-1167`
(`TryPlan`, `reconstruct_try_catch`, `parse_exception_comment`, `build_try_plan`,
`catch_body_end`, `render_try`), wired at `java.rs:11`.

- Reads `// try [0xS..0xE) catch(T) -> 0xH` lines emitted by `src/formats/java.rs:1882`, converts offsets via `func.addr`, groups by `(start,end)` and handler pc.
- Recognises: single catch (`} catch (T localN) {`), multi-catch (`} catch (A | B localN) {`), `finally` (`} finally {`), and catch bodies ending in `goto JOIN` (fallthrough out of catch; join label kept).
- Conservative fallbacks: overlapping/nested ranges, multiple handlers per range, branches into the middle of the try/handler, or an unrecognised catch terminator all keep the lifter's comment listing unchanged. No `formats/java.rs` change was needed.
- Tests: `tests/java_improve_lib.rs` (5 hand-built `.class` fixtures covering single catch, multi-catch, catch with join, finally, overlapping-range fallback).

### Before / after

Before (lifter + frontend, `java_codeattr_lib.rs` shape, try/catch was comments only):

```java
    local1 = 0;
    return;
label_1003:
    local1 = t0;
    return;
    // try [0x0..0x2) catch(java.lang.Exception) -> 0x3
```

After (structured region, from `tests/java_improve_lib.rs::simple_catch_renders_structured_region`):

```java
    try {
        return (10/arg0);
    } catch (java.lang.ArithmeticException local1) {
        return-1;
    }
```

(Test assertions check the exact headers and the absence of `// try [0x0..0x4)`.)

## 5. Improvement implemented: JVM `Signature` attribute generics

Provenance: the generic signature grammar is JVMS §4.7.9 (class, field and
method `Signature` attributes, one `u2 signature_index` each) and §4.7.9.1
(`ClassSignature`, `MethodSignature`, `FieldSignature`, type parameters and
bounds, `ClassTypeSignature` suffixes `Outer.Inner`, type arguments and
wildcards, type variables, arrays and throws). The upstream role is
Vineflower's `GenericsProcessor.java` and CFR's `ClassFile` signature parsing
(§1/§2).

Implementation:

- `src/formats/java.rs`: `parse_signature_attribute` reads the attribute
  body; `SigParser` parses class, field and method signatures with type
  variables/bounds, type arguments (`List<String>`), wildcards (`?`,
  `? extends`, `? super`), arrays, nested `Outer<T>.Inner<U>`, method type
  parameters and `throws`. Signatures are rendered as Java type strings with
  implicit `java.lang.Object` bounds omitted (`<T>`, `<T extends A & B>`).
  Malformed signatures are skipped with a `skipped malformed Signature`
  note and fall back to the raw descriptor.
- Fields are now parsed (name + `Signature` attribute) and generic fields
  surface as `[java] Field Class.field: java.util.List<T>`; class signatures
  surface as `[java] class Signature Box<T> extends java.lang.Object
  implements java.lang.Iterable<T>`. These are in `db.load_messages`, which
  `--dump-pseudocode` and the Output pane print; there is no separate class
  detail view.
- `src/model.rs`: `Database::java_method_signatures` (transient map keyed by
  method entry address, initialized empty in `Database::new`) carries the
  rendered method header to frontends.
- `src/formats/java.rs`: `method_signature` uses the generic parameter/return
  types, type parameters and `throws` clause; the first lifter line and
  `Function::prototype` carry the rendered Java header.
- `src/decompiler/frontends/java.rs`: `apply_generic_signature` restores the
  rendered header after `java_style` retokenization so generic punctuation
  (`List<? extends T>`) is not respaced or lost.

### Before / after

Before, descriptors only:

```java
    public static java.util.List f(java.lang.Object[] arg0)
```

After, from `tests/java_generics_lib.rs` (synthetic `Box<T>` class with
`<T:Ljava/lang/Object;>([TT;)Ljava/util/List<+TT;>;` on `f`):

```java
    public static <T> java.util.List<? extends T> f(T[] arg0)
```

Tests: `tests/java_generics_lib.rs` covers the generic class/field/method
fixture (`<T> List<? extends T> f(T[] x)`, `List<String> getNames()`,
interface/multi bounds, `? super`, nested `Outer<U>.Inner<String>`, throws)
and malformed class/field/method signatures falling back to descriptors.

## 6. Verification

Tree-wide gate: `cargo-1.97 check -j1 --locked --offline --lib` → `Finished dev profile`, 0 errors.

Java test suite (private `CARGO_TARGET_DIR=/tmp/opencode/javacov-t1`, deleted after):

`cargo-1.97 test -j1 --locked --offline --test java_generics_lib --test java_improve_lib --test java_patterns_lib --test java_records_lib --test java_sealed_lib --test java_codeattr_lib --test java_indy_lib --test java_deflate_lib --test java_cli --test jvm_switch_lib -- --test-threads=1`

| Test binary | Passed | Failed |
| --- | ---: | ---: |
| `java_generics_lib` (`Signature` attributes: generic class/field/method, bounds, wildcards, nested types, throws, malformed fallback) | 2 | 0 |
| `java_improve_lib` (`reconstruct_try_catch`: single catch, multi-catch, catch with join, finally, overlapping fallback) | 5 | 0 |
| `java_patterns_lib` | 7 | 0 |
| `java_records_lib` | 4 | 0 |
| `java_sealed_lib` | 3 | 0 |
| `java_codeattr_lib` | 2 | 0 |
| `java_indy_lib` | 2 | 0 |
| `java_deflate_lib` | 1 | 0 |
| `java_cli` | 1 | 0 |
| `jvm_switch_lib` | 2 | 0 |
| **Total** | **29** | **0** |

No shims were applied to the working tree; earlier unrelated concurrent-tree errors were resolved upstream by other work before the green gate and test run.
