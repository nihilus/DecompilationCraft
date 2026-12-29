# SEH, C++ EH and stack unwinding (Windows x64, ELF/DWARF, ARM)

Reference notes for recovering protected ranges, catch/termination handlers
and frame rules from a loaded binary, and for walking a live stack.

Status in this tree (checked when this file was written):

- **Unwind-metadata parsing: implemented for headers/ranges in
  [`src/disassembly/seh.rs`](../src/disassembly/seh.rs); interpretation is not.** It parses
  `.eh_frame_hdr`, CIE/FDE headers (range, personality and LSDA pointers),
  `.pdata` triplets and the `UNWIND_INFO` header (handler/chain RVA for
  version 1 only), and reports recovered function ranges. It does not
  execute `DW_CFA_*` programs or `UWOP_*` code arrays, and does not parse
  scope tables or `FuncInfo` (see [§4](#4-what-this-codebase-does-and-does-not-do)).
- **DWARF symbol reading** ([`src/symbols/dwarf.rs`](../src/symbols/dwarf.rs))
  covers `.debug_info`/`.debug_abbrev`/`.debug_line` only; CFI *programs*
  in `.debug_frame`/`.eh_frame` are still not evaluated.
- **Debugger stack walk: implemented, frame-pointer only, native Linux
  backend** ([`src/debuggers/debugger_linux.rs`](../src/debuggers/debugger_linux.rs)).

Terminology warning: on Windows x64, *unwinding a frame* (restarting in the
caller state) and *exception handling* (deciding who handles a fault/throw)
are separate steps that share the same tables. The OS unwinder always can
step frame to frame; a language-specific handler then decides, per frame,
whether that frame handles the exception, cleans up, or neither. C `__try`
SEH and MSVC C++ EH both sit on top of the same `UNWIND_INFO` machinery but
interpret the handler data differently (§1.5). This is unrelated to 32-bit
x86 SEH, which registers `EXCEPTION_REGISTRATION_RECORD` nodes on the stack
(`FS:[0]` chain) instead of using tables.

## 1. Windows x64: `.pdata`, `.xdata`, SEH and C++ EH

### 1.1 `RUNTIME_FUNCTION` entries in `.pdata`

Every non-leaf function (one that allocates stack space, calls another
function, saves nonvolatile registers, or uses EH) gets a 12-byte entry in
the image's exception directory (data directory index 3), normally the
`.pdata` section of a PE32+ image. Entries are RVA-based (offsets from the
image base, not VAs), DWORD-aligned, and **sorted ascending by
`BeginAddress`**, which is what makes binary search by PC possible.
Dynamically generated code (JIT) must register equivalent tables with
`RtlAddFunctionTable`/`RtlInstallFunctionTableCallback` or unwinding and
debugging through it are unreliable.

```c
typedef struct _RUNTIME_FUNCTION {
    ULONG BeginAddress;    // start RVA, inclusive
    ULONG EndAddress;      // first byte past the end RVA, exclusive
    ULONG UnwindData;      // RVA of UNWIND_INFO in .xdata (or .rdata)
} RUNTIME_FUNCTION;
```

Leaf functions usually have **no entry**; the unwinder treats a missing
entry as a trivial frame (pop the return address, `RSP += 8`).

### 1.2 `UNWIND_INFO` header and unwind codes in `.xdata`

`UnwindData` points at a DWORD-aligned `UNWIND_INFO`:

```c
typedef struct _UNWIND_INFO {
    UBYTE Version : 3;        // 1 = classic, 2 = + epilog codes, 3 = new layout
    UBYTE Flags   : 5;        // UNW_FLAG_* below (raw byte: Flags << 3)
    UBYTE SizeOfProlog;       // prolog length in bytes (offset of first body insn)
    UBYTE CountOfCodes;       // number of 16-bit unwind-code slots
    UBYTE FrameRegister : 4;  // frame-pointer reg number, 0 = none
    UBYTE FrameOffset   : 4;  // offset from RSP, scaled x16 (0..240 bytes)
    UNWIND_CODE UnwindCode[1];
    /* OPTIONAL ULONG ExceptionHandler;          // if EHANDLER/UHANDLER set
       OPTIONAL ULONG FunctionEntry (chained);   // if CHAININFO set
       OPTIONAL ULONG ExceptionData[];           // handler-specific */
} UNWIND_INFO;
```

`Flags` (values are the 5-bit field after shifting the top of byte 0 down):

| Flag | Value | Meaning |
|---|---|---|
| `UNW_FLAG_EHANDLER` | 0x01 | An exception-handler RVA + data follow the codes; the handler is consulted during the *search* phase. C `__try/__except`, C++ `try` (via `__CxxFrameHandler3`). |
| `UNW_FLAG_UHANDLER` | 0x02 | A termination/unwind-handler RVA + data follow; called during *unwinding* (cleanups). C `__finally`, C++ destructors/cleanups. Often set together with `EHANDLER` (value 3), pointing at the same combined handler such as `_CxxFrameHandler3`. |
| `UNW_FLAG_CHAININFO` | 0x04 | No handler here; a chained 12-byte `RUNTIME_FUNCTION` follows instead (§1.3). `EHANDLER`/`UHANDLER` must be clear. |

The handler/chain payload starts at
`header + 4 + ((CountOfCodes + 1) & ~1) * 2` bytes — codes are padded to an
even slot count — and is DWORD-aligned. The length of the language-specific
data after a handler RVA is **not stored anywhere**; a parser must know the
handler (`__C_specific_handler`, `__CxxFrameHandler3`, `__GSHandlerCheck_*`,
GCC's `__gxx_personality_seh0`, …) to know how much data belongs to it.
Sources: Microsoft Learn, [x64 exception handling][ms-x64-eh] and
[`RUNTIME_FUNCTION`][ms-runtime-fn].

#### Unwind code slots

Each slot is 16 bits: byte 0 = `CodeOffset` (offset from the function start
to just past the prolog instruction this code undoes), byte 1 low nibble =
`UnwindOp`, high nibble = `OpInfo`. Slots are stored in **descending**
`CodeOffset` order, i.e. reverse prolog order, so the unwinder just walks
the array and undoes each instruction backwards. Multi-slot operands are
stored in the following slot(s) as raw `USHORT FrameOffset` words.

| Op | Name | Info / extra slots | Reverse action (what the unwinder does) |
|---|---|---|---|
| 0 | `UWOP_PUSH_NONVOL` | info = GPR number | `reg = [RSP]; RSP += 8` (undoes a `push`) |
| 1 | `UWOP_ALLOC_LARGE` | info 0: next slot ×8; info 1: next two slots = u32 size | `RSP += size` (undoes `sub rsp, huge`) |
| 2 | `UWOP_ALLOC_SMALL` | info = size/8 − 1 (slots 1) | `RSP += info*8 + 8` (8..128 bytes) |
| 3 | `UWOP_SET_FPREG` | none (header FrameRegister/FrameOffset used) | `FPreg = RSP + FrameOffset*16` (undoes `mov rbp, rsp` etc.; later/earlier saves become FP-relative) |
| 4 | `UWOP_SAVE_NONVOL` | info = GPR, next slot ×8 | `reg = [frameBase + off]` (undoes `mov [rsp+off], reg`) |
| 5 | `UWOP_SAVE_NONVOL_FAR` | info = GPR, next two slots = u32 offset | same, unscaled 32-bit offset |
| 6 | `UWOP_EPILOG` (v2 only, undocumented by Microsoft) | see below | marks epilog ranges; not a prolog undo |
| 8 | `UWOP_SAVE_XMM128` | info = XMM number, next slot ×16 | `xmm = [frameBase + off]` (undoes `movaps`) |
| 9 | `UWOP_SAVE_XMM128_FAR` | info = XMM, next two slots = u32 offset | same, unscaled |
| 10 | `UWOP_PUSH_MACHFRAME` | info 0 = no error code, 1 = error code | accounts for a 40-byte (48 with error code) machine frame (SS, RSP, EFLAGS, CS, RIP) pushed by hardware for an interrupt/exception entry; unwinding skips it (`RSP += 40/48`) and takes RIP from it |

Common confusions to avoid in a parser:

- The MASM directive `.PUSHFRAME` generates `UWOP_PUSH_MACHFRAME` (10) —
  there is no separate `UWOP_PUSH_FRAME` opcode in the x64 enum.
- Op 7 is spare/reserved in the current enum; some old headers name 6/7 as
  legacy v1 `SAVE_XMM`/`SAVE_XMM_FAR`, which are a different (Itanium-era)
  numbering. Do not decode 6 as an XMM save on version 2+.
- GPR numbers in `OpInfo`/`FrameRegister` use instruction-encoding order:
  0 RAX, 1 RCX, 2 RDX, 3 RBX, 4 RSP, 5 RBP, 6 RSI, 7 RDI, 8–15 R8–R15.
  `FrameRegister == 0` in the header means "no frame register", not RAX.
- `frameBase` for `SAVE_*` offsets is the current RSP while unwinding in
  reverse, except that once `UWOP_SET_FPREG` has been applied it is the
  establisher FP value.
- Allocation encodings are chosen shortest-first: 8–128 bytes
  `ALLOC_SMALL`, up to 512K−8 `ALLOC_LARGE` info 0, larger `ALLOC_LARGE`
  info 1.

`UWOP_EPILOG` (version 2, handled by LLVM/binutils/.NET but not in
Microsoft's published enum): the epilog codes sit at the head of the code
array. The first carries the epilogue size in its offset byte, with
`OpInfo` bit 0 set if an epilogue ends the function; each subsequent code
carries a 12-bit distance from `EndAddress` back to an epilogue start
(zero = padding). Purpose: an unwinder can tell a PC inside an epilogue —
where the frame is already partly dismantled — without pattern-matching
epilogue instructions.

Version 3 (`UNWIND_INFO_V3`, see Microsoft's
[x64 Unwind Information V3][ms-unwind-v3]) reuses the same header flag bits
plus `UNW_FLAG_LARGE` (0x08) but replaces the code array with a packed
payload (`PayloadWords`, prolog op list, up to 7 epilog descriptors). The
handler/chain payload is still located the same way (header + payload,
DWORD-aligned). The current [`src/disassembly/seh.rs`](../src/disassembly/seh.rs) summary decodes
only the header fields for any version and extracts the tail RVA only for
version 1; v2/v3 payloads must not be misread as v1 code arrays.

### 1.3 Chained unwind info (fragments / shrink-wrapping)

A function whose body is split (e.g. a cold part, or nonvolatile saves
delayed until after the entry prolog) can have several `RUNTIME_FUNCTION`
fragments covering disjoint ranges. A fragment whose prolog work is
"continued" by an earlier fragment carries `UNW_FLAG_CHAININFO`: after its
own codes (padded as usual) sits a full 12-byte `RUNTIME_FUNCTION` for the
primary fragment. Unwinding applies the fragment's codes, then follows the
chain and applies the primary's codes, recursively, until a
`UNW_FLAG_CHAININFO`-clear entry is reached. The chained entry's
frame-register/FrameOffset fields must match the primary's. Net effect for
a static parser: one logical function's rules = concatenation of the chain,
and the handler (if any) lives only on the primary entry.

### 1.4 `RtlLookupFunctionEntry` and `RtlVirtualUnwind`, step by step

APIs: [`RtlLookupFunctionEntry`][ms-lookup],
[`RtlVirtualUnwind`][ms-virtual-unwind].

**Lookup(ControlPc) → (entry, ImageBase)**

1. Find the module/function table containing `ControlPc` (loaded image
   tables plus dynamically registered JIT tables; an unwind-history cache
   may answer first).
2. Binary-search that module's sorted `.pdata` for
   `BeginAddress <= Pc < EndAddress`. (Unwinders pass a *return-address*
   PC adjusted by −1 for caller frames, so a call that is the last
   instruction of a function still resolves to that function, not the
   next one.)
3. No hit → `NULL` (leaf or foreign code). Hit → the entry plus the
   module's image base; all RVAs in the entry are resolved against it.

**VirtualUnwind(HandlerType, ImageBase, ControlPc, entry, Context) → handler or NULL** — one frame:

1. `info = ImageBase + entry.UnwindData`. If `EHANDLER`/`UHANDLER` is set,
   compute `HandlerData` (payload after the aligned code array) and return
   `ImageBase + ExceptionHandlerRVA` as the handler to call; the caller —
   the OS dispatcher, or a debugger simulating it — decides whether to
   invoke it based on the current phase. If neither flag is set, return
   `NULL`. If `CHAININFO`, remember the chained entry for step 4.
2. Decide how much of the prolog had executed: `limit = min(ControlPc −
   entry.BeginAddress, info.SizeOfProlog)` (if the PC is past the prolog,
   every code applies). Walk the code array in stored (descending) order,
   maintaining a slot index so multi-slot operands are skipped correctly:
   - code with `CodeOffset > limit` (and PC inside the prolog): instruction
     not yet executed — skip its action but still consume its operand slots;
   - otherwise apply the reverse action from the table in §1.2.
   With version 2 epilog codes, first check whether the PC lies in a listed
   epilogue range and handle it as an epilogue PC rather than a body PC.
3. After the codes, the top of stack is the return address pushed by the
   caller's `call`: `Context.Rip = [Context.Rsp]; Context.Rsp += 8;`
   (for `UWOP_PUSH_MACHFRAME` frames the RIP comes from the machine frame
   instead). `EstablisherFrame` is set to the frame base established for
   this frame before the return address is popped — this is what language
   handlers use to reach locals/registers.
4. If `CHAININFO`, repeat steps 1–3's code application with the chained
   entry's `UNWIND_INFO` (recursively) *before* popping the return address
   in step 3 — fragment codes were recorded after the primary's in program
   order, so they are undone first.
5. `entry == NULL` shortcut: leaf frame — `Rip = [Rsp]; Rsp += 8`.

**Whole-stack dispatch** (what `RtlDispatchException`/`RtlUnwindEx` do,
and what a debugger's "unwind until handler" loop mimics):

```
ctx = exception context (rip/rsp/regs at fault)
loop:                                  # search phase
    entry, base = Lookup(adjust(ctx.Rip)) or leaf
    handler = VirtualUnwind(EHANDLER, base, ctx.Rip, entry, ctx, &data, &frame)
    if handler: disp = handler(excRecord, frame, ctx, dispatcherCtx)
        CONTINUE_EXECUTION  -> resume with ctx as handler left it (Rip moved
                               to the handler block); done
        CONTINUE_SEARCH     -> continue loop (ctx now describes the caller)
    stop when Rip == 0 / no module owns it
# unwind/cleanup phase (only reached once a handler is known, or for
# __finally / stack unwinding without an exception): walk again with
# UHANDLER, invoking each frame's handler DATA funclets frame by frame;
# a __finally funclet rewrites ctx.Rip to its continuation, which re-enters
# the loop for the remaining frames.
```

Dispositions are `EXCEPTION_CONTINUE_EXECUTION` (−1),
`EXCEPTION_CONTINUE_SEARCH` (0) and `EXCEPTION_NESTED_UNWIND` (2) for the
handler return; the `__except` *filter* funclet (§1.5) instead returns
`EXCEPTION_CONTINUE_EXECUTION` (−1), `EXCEPTION_CONTINUE_SEARCH` (0) or
`EXCEPTION_EXECUTE_HANDLER` (1). Keeping those two enums apart is the
single most common misreading of scope tables.

### 1.5 Handler data: `__try/__except` scope tables and C++ `FuncInfo`

When a flag bit is set, the 4 bytes after the codes are the handler RVA,
and everything after that (to the end of the `.xdata` blob) is data in a
format only that handler understands. Two layouts cover almost all MSVC
output (field layouts below are the x64 forms: DWORD RVAs/int32
displacements from the image base rather than pointers).

**`__C_specific_handler` — C SEH.** Handler data is a `SCOPE_TABLE_AMD64`:

```c
struct { DWORD Count;
         struct { DWORD BeginAddress, EndAddress,   // guarded range (RVAs)
                  HandlerAddress,                    // filter or __finally funclet
                  JumpTarget; } ScopeRecord[1]; }   // __except block / unwind continuation
```

For each record containing the faulting RIP (and not already passed), the
handler evaluates the *filter funclet* — which runs in the guarded scope
and returns one of the three filter dispositions above. On
`EXECUTE_HANDLER` it sets `Context.Rip = JumpTarget` (in this frame) and
returns `CONTINUE_EXECUTION` to the dispatcher. For `__try/__finally` the
same table is used with `UHANDLER`: during unwinding the funclet at
`HandlerAddress` runs the finally block, then resumes unwinding from
`JumpTarget`. With `/GS`, the handler is `__GSHandlerCheck_SEH` and the
payload is scope table + GS cookie-check data — parse the scope table the
same way, ignore the trailer.

**`_CxxFrameHandler3` — MSVC C++ EH** (and `__GSHandlerCheck_EH`, plus the
compressed `…4` variants). Handler data is an RVA to a `FuncInfo`:

```c
typedef struct _s_FuncInfo {
    unsigned magicNumber : 29;   // 0x19930522 for VC8+; top 3 bits are flags
    unsigned bbtFlags    : 3;
    __ehstate_t maxState;        // number of EH states
    int dispUnwindMap;           // RVA of UnwindMapEntry[maxState]
    unsigned nTryBlocks;
    int dispTryBlockMap;         // RVA of TryBlockMapEntry[nTryBlocks]
    unsigned nIPMapEntries;      // reserved on x86; used on x64
    int dispIPtoStateMap;        // RVA of IpToStateMapEntry[]
    int dispUnwindHelp;
    int dispESTypeList;          // union with EHFlags in later versions
    int EHFlags;
} FuncInfo;
```

Referenced tables:

- `IpToStateMapEntry { DWORD codeOffset; int state; int pmd; }` — code
  range → EH state at that point. On x64 this (not a frame slot written at
  runtime, as on x86) is how the handler recovers try ranges statically;
  `pmd` is handler-version auxiliary data a range parser can ignore.
- `UnwindMapEntry { int toState; DWORD dispAction; }` — per state, the
  funclet to run when leaving the state (destructors/cleanups as the state
  number decreases during unwinding).
- `TryBlockMapEntry { int tryLow, tryHigh, catchHigh; unsigned nCatches;
  int dispHandlerArray; }` — one `try` per entry; `tryLow..tryHigh` are
  *state numbers*, converted to address ranges via the IP-to-state map,
  `catchHigh` is the highest state inside its catch blocks.
- `HandlerType` (one per `catch` clause, a.k.a. `CatchHandler` in other
  tools): `{ UINT32 adjectives; int dispTypeDescriptor; int
  dispCatchObj; int dispHandlerAddress; int dispThrowInfo; }` —
  adjectives: 1 = const, 2 = volatile, 8 = caught by reference;
  `dispTypeDescriptor` = RVA of the RTTI `TypeDescriptor`, 0 (or null)
  for `catch (...)`; `dispCatchObj` = establisher-frame offset where the
  caught object is stored (0 = nothing to materialise);
  `dispHandlerAddress` = RVA of the catch funclet (continues after the
  `try`); `dispThrowInfo` points at the `ThrowInfo` used for type
  matching (`CatchableTypeArray` of `CatchableType` RTTI entries).

Static recovery therefore needs no execution: IP-to-state ranges +
try-block map + handler types give protected ranges, catch types, catch
object offsets and cleanup funclets. What must *not* be faked is the
runtime two-phase dance (search without side effects, then unwind running
`UnwindMap` actions in state order) — that is dispatcher behaviour, only
worth simulating if a future feature executes funclets.

MinGW-w64/Clang-Windows binaries use yet another personality,
`__gxx_personality_seh0`, whose handler data is a GCC-style LSDA
(§2.4) instead of a `FuncInfo`. A `.pdata` parser should record the handler
RVA + name and branch on it, exactly like `_CxxFrameHandler3` above.

Sources: Microsoft Learn [Structured Exception Handling (C/C++)][ms-seh],
[try-except statement][ms-try-except],
[`__C_specific_handler`][ms-c-specific]; Microsoft C++ blog,
[Making C++ Exception Handling Smaller On x64][ms-eh-smaller] (compressed
`FuncInfo`); ReactOS Techwiki SEH64 (field-level layouts for scope table /
`FuncInfo` / `HandlerType`, corroborated against the structures above).

## 2. ELF/DWARF unwinding: `.eh_frame`, `.eh_frame_hdr`, `.debug_frame`

The DWARF call-frame-information (CFI) model: a tiny bytecode program per
function describes, for every PC row, how to compute the **canonical frame
address (CFA)** and where each register's caller-saved value lives. The
unwinder interprets the program to build one row, computes the CFA, reads
the saved registers, and repeats in the caller. The same format serves
runtime exception handling (`.eh_frame`, loaded, SHF_ALLOC) and debugging
(`.debug_frame`, not loaded). Normative text: DWARF 5 §6.4
([PDF][dwarf5-pdf], [standard page][dwarf5-page]); GNU details in the
[LSB exception-frame chapter][lsb-ehframe]. LLVM's
[Exception Handling][llvm-eh] doc and libunwind's `DwarfParser` are the
reference implementations to mirror.

### 2.1 `.eh_frame_hdr` — the FDE index

`PT_GNU_EH_FRAME` points the runtime at `.eh_frame_hdr` (so no section
headers are needed — this survives stripping). Layout:

```
u8 version                 // 1
u8 eh_frame_ptr_enc        // DW_EH_PE_* encoding of the pointer below
u8 fde_count_enc           // DW_EH_PE_* encoding (or DW_EH_PE_omit = 0xFF)
u8 table_enc               // DW_EH_PE_* encoding of table pairs
... eh_frame_ptr           // encoded per eh_frame_ptr_enc (usually pcrel sdata4)
... fde_count              // encoded per fde_count_enc (usually udata4)
{srec initial_location, srec fde_offset} [fde_count]   // sorted by initial_location
```

`DW_EH_PE_*` byte = format (low nibble: 0 absptr, 1 uleb128, 2 udata2,
0x0A sdata2, 3 udata4, 0x0B sdata4, 4 udata8, 0x0C sdata8) | application
(high nibble: 0x00 absolute, 0x10 pcrel, 0x20 datarel, 0x30 textrel, 0x40
libdatarel, 0x50 libtextrel) | 0x80 indirect (the value is a GOT-slot
address to dereference) | 0xFF omit. Table entries are almost always
`datarel | sdata4` (0x3B): both words are offsets relative to the start of
`.eh_frame_hdr`. Lookup is binary search for the greatest
`initial_location <= pc`, then confirm `pc < initial_location +
address_range` in the FDE. Without the header, fall back to scanning
`.eh_frame` linearly (what libunwind does when no index is present).

### 2.2 CIE and FDE records

`.eh_frame` (and `.debug_frame`) is a sequence of length-prefixed records,
aligned to the address size. A record whose CIE-pointer field is the
terminator is a **CIE** (Common Information Entry, shared defaults); any
other is an **FDE** (Frame Description Entry, one per function/range)
pointing back to its CIE. `length == 0xFFFFFFFF` introduces a 64-bit
DWARF64 length.

**CIE:** `length`, CIE-id, `version` (u8; 1, 3 or 4), augmentation string
(NUL-terminated), `code_alignment_factor` (ULEB128), `data_alignment_factor`
(SLEB128, typically −8 on x86-64, −4/−16 elsewhere), return-address register
(u8 in v1, ULEB128 in v3+; x86-64 = 16/RIP, AArch64 = 30/LR), [v4+ only:
address-size u8, segment-descriptor-size u8], augmentation data (if `z`),
initial CFI instructions, padding.

**FDE:** `length`, CIE-pointer, `initial_location`, `address_range`
(ULEB128), augmentation data (if the CIE has `z`; in practice the LSDA
pointer), CFI instructions, padding.

Differences between the two sections at this level:

| | `.eh_frame` | `.debug_frame` |
|---|---|---|
| CIE-id | 0 | 0xFFFFFFFF |
| FDE CIE-pointer | offset *backwards* from the CIE-pointer field to the CIE | absolute section offset of the CIE |
| `initial_location` | encoded per CIE `R` encoding (relocations applied by the linker) | plain address-size field |
| augmentation | GNU extensions (`zR`, `zPLR`, …) for personality/LSDA | normally empty string |
| loaded? | yes, `PT_GNU_EH_FRAME` + segment | no; debug info only |

### 2.3 Augmentation strings

The CIE augmentation string is a sequence of characters; operands appear
in the augmentation data **in string order**, right after the
return-address register (and after the `z` length, below):

| Char | Operand | Meaning |
|---|---|---|
| `z` | ULEB128 byte length of the rest of the augmentation data | must be first if present; also introduces a matching length-prefixed augmentation area in each FDE. Plain C is typically `"zR"`, C++ typically `"zPLR"`. |
| `R` | 1 byte: `DW_EH_PE_*` encoding for the FDEs' `initial_location` | lets FDE PC ranges be PC-relative 4-byte values instead of full addresses |
| `L` | 1 byte: encoding for the LSDA pointer | the FDE augmentation data holds the function's LSDA (§2.4) |
| `P` | 1 byte personality encoding + encoded personality-routine pointer | the language personality shared by all FDEs using this CIE; often `0x9B` = indirect pcrel sdata4, i.e. a `DW.ref.__gxx_personality_v0` GOT slot, so one CIE serves position-independent code |
| `S` | none | signal frame: the "caller" is a signal handler/kernel trampoline; CFA/return rules are synthetic |
| `B`, `G` | vendor/GNU extensions | tolerate per implementation (LLVM's linker-side reader skips them as operand-less); an unknown character makes the CIE malformed — fail that FDE, don't guess |

### 2.4 LSDA and personality routines (Itanium C++ ABI)

The personality named by `P` is per-compilation-unit; the LSDA named by
`L` is per-function, in `.gcc_except_table`. The personality is called by
the unwinder for each frame with `(version, actions, exceptionClass,
exceptionObject, unwindContext)` and returns `_UR_*` reason codes:

- **Phase 1 — search** (`_UA_SEARCH_PHASE`): the personality reads the
  frame's LSDA, tests no types and runs no cleanup; it only answers
  "would this frame handle it?" (`_UR_HANDLER_FRAME`) or "keep going"
  (`_UR_NO_HANDLER`). Finding a handler before destroying anything is the
  whole point of two-phase unwinding.
- **Phase 2 — cleanup** (`_UA_CLEANUP_PHASE`): frames between throw and
  handler run their cleanup landing pads; at the handler frame the
  personality installs the landing-pad context (IP/SP via
  `_Unwind_SetIP`/`_Unwind_SetSP`) and returns `_UR_HANDLER_INSTALLED`.

LSDA layout (what `__gxx_personality_v0` parses):

```
u8  lpStartEncoding, ttypeEncoding, callSiteEncoding   // DW_EH_PE_* bytes;
                                                       // omit = 0xFF
ULEB callSiteTableLength
call-site entries { start, length, landingPadOffset    // encoded per callSiteEncoding;
                    action (ULEB) }                    // landingPadOffset 0 = terminator
action table: { SLEB128 typeIndex (<=0: 0 = cleanup, -k = type table entry k from the end),
                ULEB128 nextAction }                   // 0 terminates the chain
type table: pointers (ttypeEncoding), growing backwards from the LSDA end
```

A call-site entry whose PC range (`regionStart + start .. + length`)
contains the (return-address-adjusted) PC selects a landing pad offset
(relative to the LPStart base) and an action index; the action chain says
which cleanups run and which type-table index is matched against the
exception's typeinfo. This is the ELF analogue of the Windows
`FuncInfo`/try-block tables in §1.5 — same information, different
encoding, plus an explicit search phase.

### 2.5 CFI instructions and computing one frame

CIE initial instructions define the entry row (x86-64 typical:
`DW_CFA_def_cfa rsp, 8; DW_CFA_offset rip, 1` — i.e. saved RIP at CFA−8
because `data_alignment_factor` is −8). FDE instructions then mutate the
row; `DW_CFA_advance_loc*` moves the row boundary forward by
`delta * code_alignment_factor`. Key opcodes (DWARF 5 Table 7.29; the two
high bits are folded into the opcode for the first three):

| Opcode | Encoding | Rule it establishes |
|---|---|---|
| `DW_CFA_advance_loc` / `_loc1/2/4` | 0x40\|delta / 0x02 / 0x03 / 0x04 | new row starts at PC + delta |
| `DW_CFA_offset` | 0x80\|reg, ULEB factored offset | reg saved at CFA + factored×data-align |
| `DW_CFA_offset_extended{,_sf}` | 0x05 / 0x11, reg + ULEB/SLEB factored | same, full register numbering / signed |
| `DW_CFA_restore{,_extended}` | 0xC0\|reg / 0x06 | reg returns to its CIE-initial rule |
| `DW_CFA_def_cfa` | 0x0C, ULEB reg, ULEB byte offset | CFA = reg + offset |
| `DW_CFA_def_cfa_sf` | 0x12, ULEB reg, SLEB factored | CFA = reg + factored×data-align |
| `DW_CFA_def_cfa_register` / `_offset{,_sf}` | 0x0D / 0x0E / 0x13 | change one half of the CFA rule |
| `DW_CFA_def_cfa_expression` | 0x0F, block | CFA = result of evaluating a DWARF expression |
| `DW_CFA_register` | 0x09, reg, other-reg | caller's reg = current value of other-reg |
| `DW_CFA_same_value` / `DW_CFA_undefined` | 0x08 / 0x07 | unchanged / caller value meaningless |
| `DW_CFA_val_offset{,_sf}` | 0x14 / 0x15 | caller's reg *value* = CFA + offset (address itself, not loaded) |
| `DW_CFA_expression` | 0x10, reg, block | expression yields the *address* the saved value is loaded from |
| `DW_CFA_val_expression` | 0x16, reg, block | expression yields the saved value directly |
| `DW_CFA_remember_state` / `_restore_state` | 0x0A / 0x0B | push/pop the current row (epilogue tricks) |
| `DW_CFA_nop`, `DW_CFA_set_loc` | 0x00 / 0x01 | padding / absolute new row PC |

One-frame unwind with a row: evaluate the CFA rule against the current
register file (for `expression` rules, evaluate the DWARF expression with
the CFA already pushed on the expression stack and the current registers
readable via `DW_OP_regX`/`DW_OP_bregX`), then for each register apply its
rule — `offset` loads from CFA+offset in the target's memory, `register`
copies, `same_value` keeps. The return-address register's rule gives the
caller's PC, the CFA becomes the caller's SP. Caller lookup uses
return-address − 1 for the same boundary reason as §1.4. Expressions are
the general escape hatch (CFA in a callee-saved register, register saved
in another register, stack realignment), which is exactly why a partial
evaluator that only handles `def_cfa reg+off` breaks on optimized code —
see §4.

### 2.6 `.debug_frame` vs `.eh_frame`, summarised

Same CIE/FDE/CFI machinery; `.debug_frame` differs only in the header
details in §2.2, the lack of augmentation/personality/LSDA, and not being
loaded at runtime (it may be compressed `.zdebug_frame`, split-DWARF, or
simply absent after stripping, whereas `.eh_frame` must survive for C++
exceptions to work at all). A debugger should try `.debug_frame` for exact
rules when symbols are present and fall back to `.eh_frame`.

## 3. ARM notes (brief)

**AArch64 ELF uses DWARF `.eh_frame` like other ELF targets** — not
`.ARM.exidx` (that is 32-bit ARM only). Two AArch64 specifics matter:

- **Pointer authentication (`paciasp`/`autiasp`).** With
  `-mbranch-protection=pac-ret`, `paciasp` signs LR (x30) on entry and
  `autiasp` authenticates/strips it in the epilogue before `ret`. A saved
  LR read back by an unwinder may therefore carry a PAC in its top bits:
  it is not directly a valid PC until the unwinder authenticates/strips it
  (CFI for such frames can carry the authentication as a DWARF expression
  on the return register, and libunwind/gdb handle the signed case).
  Symbolising a PAC-tagged LR as-is lands in garbage. See Clang's
  [Return Address Authentication Hardening][clang-pac] notes.
- Register numbering: FP = x29, LR = x30 and return-address register
  column 30 in the CIE; SP is pseudo-register 31 in CFA rules.

(Windows ARM64 PE is a third variant — 8-byte `.pdata` entries with packed
unwind data in `.xdata` — out of scope here; do not feed it to the x64
parser of §1.)

**32-bit ARM EHABI** (`.ARM.exidx`/`.ARM.extab`, located at runtime via the
`PT_ARM_EXIDX` program header) is a different, compact format:

- `.ARM.exidx`: sorted 8-byte entries `{prel31 function start, word2}`.
  `word2 == 1` = `EXIDX_CANTUNWIND`; bit 31 set = inline compact unwind
  entry (personality index in the top bits, then unwind opcodes);
  otherwise `word2` is a prel31 offset to the function's `.ARM.extab`
  entry. An entry covers code up to the next entry's start.
- `.ARM.extab`: generic model = prel31 personality routine + ULEB word
  count + unwind-opcode words + the personality's LSDA (GCC LSDA format as
  in §2.4); compact model = top byte `0x80 | personality` (`pr0..pr2` =
  `__aeabi_unwind_cpp_pr0..2`) + opcodes + handler descriptors.
- Unwind opcodes are byte-sized stack ops (`vsp += …`, pop register
  mask/range, `vsp = rN`, finish `0xB0`, …) interpreted by
  `__aeabi_unwind unwinder` code; see LLVM's `ARMEHABI.h` opcode enum and
  the ARM EHABI document. Lookup is the same sorted-index binary search as
  `.eh_frame_hdr`.

## 4. What this codebase does and does not do

### Implemented

- **Unwind-metadata header parsing and range recovery** —
  [`src/disassembly/seh.rs`](../src/disassembly/seh.rs) (exported as `pub mod seh`; `seh::apply`
  runs in the post-load path in `src/formats/mod.rs`). Bounds-checked,
  little-endian throughout; truncated/unknown input yields empty results,
  never a panic. What it does:
  - `parse_eh_frame_hdr{,_at}`: decodes the four header bytes and the
    sorted `(initial_location, fde_ptr)` table per their `DW_EH_PE_*`
    encodings (`DW_EH_PE_OMIT` = no table/count). `pcrel` resolves
    against the section base in the `_at` form (offset 0 in the plain
    form); `textrel`/`datarel`/`funcrel` and `indirect` decode as the raw
    value because a bare slice has no base address or memory to
    dereference.
  - `parse_cie`/`parse_fde{,_with_cie}`/`parse_eh_frame{,_at}`: CIE
    version, augmentation string, address size, personality pointer +
    encoding (`P`), LSDA encoding (`L`), FDE encoding (`R`) and the `z`
    flag; per-FDE `FdeInfo { start, end, personality, lsda, fde_addr }`.
    One subtlety it already handles: only the *format* nibble of `R`
    applies to `address_range`, never the application (never pcrel).
  - `parse_pdata`: 12-byte little-endian `RUNTIME_FUNCTION` triplets.
  - `unwind_info_summary`: one-line decode of version, flags, prolog
    size, code-slot count, frame register/offset, plus the handler RVA
    (or chained-begin) — for **version 1 only**, since later versions
    interleave epilogue slots before the tail. Out-of-bounds input gives
    an `out-of-bounds` string, not a panic. The code array itself is not
    interpreted.
  - `apply(db)` / `recovered_ranges(db)`: collect ranges from
    `debug_sections` named `eh_frame`/`eh_frame_hdr` and from segments
    named `.eh_frame`/`.eh_frame_hdr`/`.pdata`; a bare `.eh_frame_hdr`
    contributes starts bounded by the next start or the containing
    executable segment's end. Ranges are filtered to executable segments
    whose start is not already a function. The PE image base is not
    stored in `Database`, so `.pdata` RVAs are rebased by a scored guess
    (min segment − 0x1000, `.text` − 0x1000, or 0) — see the limits below.
    `apply` only reports: `[SEH] recovered function range … from …`
    lines plus `[SEH] personality <name>` for `__gxx_personality*` /
    `__gcc_personality*` / `*_except_handler*` symbols. **It creates no
    `Function` entries**; callers wanting ranges use `recovered_ranges`.
    Ten unit tests cover hdr decoding (abs + pcrel + unknown-encoding),
    CIE/FDE parsing, `.pdata` triplets, the `UNWIND_INFO` summary and
    range recovery.
- **Debugger frame-pointer walk** — [`src/debuggers/debugger_linux.rs`](../src/debuggers/debugger_linux.rs):
  `Debugger::unwind_frames(max_frames) -> Vec<FrameInfo { rip, rsp, rbp,
  func_addr: None }>` built on the pure helper `next_frame(rbp, read)`,
  which reads saved rbp at `[rbp]` and the return address at `[rbp + 8]`
  and yields `(next_rbp, return_addr)`; the caller frame gets
  `rsp = rbp + 16`. It stops on `max_frames`, `rbp == 0`, a failed memory
  read, or a non-increasing (zero/cyclic/decreasing) saved rbp —
  unit-tested (`next_frame_follows_chain_of_three`, `…_stops_on_cycle`,
  `…_stops_on_zero`, `…_stops_on_read_failure`). Limits are inherent to the
  technique, not bugs: it needs a `push rbp; mov rbp, rsp` prologue, so it
  stops at the first optimized (rsp-relative) or leaf frame; `func_addr`
  is left for the caller to resolve against the database. It exists only
  on the native Linux ptrace backend (`debugger.rs`'s `NativeDebugger`
  alias) — the GDB-stub and stub backends expose registers/stack dumps but
  no frame walk.
- **C++ EH detection heuristic (ELF)** —
  [`src/formats/elf.rs`](../src/formats/elf.rs) `detect_cpp_exception_handling`:
  requires a `.eh_frame_hdr`/`.eh_frame` section *and* a personality/C++
  marker (`__gxx_personality_v0`, `__gcc_personality_v0`,
  `__cxa_begin_catch`, `__cxa_throw`, `__clang_call_terminate`,
  `_Unwind_Resume`, or `_ZTV`/`_ZTI`/`_ZTS` prefixes, searched in symbols,
  imports, functions and raw string sections), then only annotates
  `Database.compiler` and adds a load message. That function itself
  parses no CIE/FDE/LSDA (header parsing lives in `seh.rs`, above).
- **DWARF symbols** — [`src/symbols/dwarf.rs`](../src/symbols/dwarf.rs):
  v2–v5 DIE walk over `.debug_info`/`.debug_abbrev` plus the `.debug_line`
  program. No `.debug_frame` reading; per the README limitations, DWARF
  location lists and expressions are not evaluated.
- **PE sections** — [`src/formats/pe.rs`](../src/formats/pe.rs) maps
  sections generically (its remit is sections/exports/imports/CodeView);
  `seh::apply` then consumes the segment named `.pdata` as above. The PE
  loader does not record the image base or section RVAs in `Database`
  (only segment VAs), which is why range recovery has to guess the base.

### Not implemented (planned / future work)

- **Interpreting unwind rules — future work.** `src/disassembly/seh.rs` recovers
  ranges and decodes headers, but no `UWOP_*` code array is ever applied:
  there is no per-PC frame rule for Windows functions yet. Next steps, in
  order: decode v1/v2 code arrays (descending offsets, multi-slot
  operands, `SET_FPREG`/`SAVE_*` bases, chain following, epilog ranges)
  into a per-function rule; then handler-data parsing —
  `__C_specific_handler` scope tables (`__try` ranges),
  `_CxxFrameHandler3` `FuncInfo`/try-block/catch tables (ranges via
  IP-to-state, catch types/offsets, unwind funclets), and the MinGW
  `__gxx_personality_seh0` LSDA branch. All bounds-checked against the
  image, following the `dwarf.rs` pattern of short results on hostile
  input.
- **DWARF CFI program evaluation — future work.** CIE/FDE *headers* are
  parsed (ranges, personality, LSDA pointers), but the CFI instruction
  bytes are never executed: no `DW_CFA_*` row state machine, no
  `.eh_frame_hdr` binary-search lookup at unwind time, and no
  `.debug_frame` section is ever looked up (`parse_eh_frame_at` walks
  eh_frame-style CIEs, `CIE_id == 0`, although the CIE/FDE parsers
  tolerate a few `.debug_frame` spellings such as the v4 header fields
  and an absolute CIE pointer). The **full CFA expression
  evaluator** is explicitly the hard part left for later:
  `DW_CFA_def_cfa_expression`, `DW_CFA_expression` and
  `DW_CFA_val_expression` need a bounded DWARF expression interpreter
  (`DW_OP_regx`, `DW_OP_bregx`, `DW_OP_deref`, `DW_OP_plus_uconst`,
  `DW_OP_call_frame_cfa`, constants, …) over a register/memory abstraction
  shared by the static loader and the debugger. Until then, do not claim
  eh_frame-based stack walking works on optimized binaries.
- **Debugger integration** beyond the rbp walk, and **ARM specifics**
  (PAC-authenticated LR handling, `.ARM.exidx`), are likewise future work;
  §3 is reference only.
- **Executing handlers/funclets** (simulating dispatch, running destructors
  or catch bodies) is out of scope for a static decompiler: recover the
  metadata, never call it.

## Sources

- Microsoft Learn — [x64 exception handling][ms-x64-eh] (§1.1–1.3, unwind
  codes, chained info), [`RUNTIME_FUNCTION`][ms-runtime-fn],
  [x64 Unwind Information V3][ms-unwind-v3]
- Microsoft Learn — [`RtlLookupFunctionEntry`][ms-lookup],
  [`RtlVirtualUnwind`][ms-virtual-unwind] (§1.4)
- Microsoft Learn — [Structured Exception Handling (C/C++)][ms-seh],
  [try-except statement][ms-try-except], [`__C_specific_handler`][ms-c-specific] (§1.5)
- Microsoft C++ Team Blog — [Making C++ Exception Handling Smaller On x64][ms-eh-smaller] (`FuncInfo` field layout)
- ReactOS Wiki — [Techwiki:SEH64](https://reactos.org/wiki/Techwiki:SEH64) (scope-table and `FuncInfo`/`HandlerType` layouts)
- DWARF standard — [Version 5 PDF][dwarf5-pdf], [standard page][dwarf5-page] (§6.4 CFI, Table 7.29 opcodes)
- Linux Standard Base — [`.eh_frame` chapter][lsb-ehframe] (CIE/FDE/augmentation)
- LLVM — [Exception Handling][llvm-eh] (personalities, landing pads);
  libunwind [`DwarfParser.hpp`](https://github.com/llvm/llvm-project/blob/main/libunwind/src/DwarfParser.hpp),
  [`UnwindCursor.hpp`](https://github.com/llvm/llvm-project/blob/main/libunwind/src/UnwindCursor.hpp)
- Clang — [Return Address Authentication Hardening][clang-pac] (`paciasp`/`autiasp`)
- ARM — [EHABI (`ehabi32.rst`)](https://github.com/ARM-software/abi-aa/blob/main/ehabi32/ehabi32.rst);
  LLVM [`ARMEHABI.h`](https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/Support/ARMEHABI.h) (`.ARM.exidx` opcodes)

[ms-x64-eh]: https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64
[ms-runtime-fn]: https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-runtime_function
[ms-unwind-v3]: https://learn.microsoft.com/en-us/cpp/build/x64-unwind-information-v3?view=msvc-170
[ms-lookup]: https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtllookupfunctionentry
[ms-virtual-unwind]: https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlvirtualunwind
[ms-seh]: https://learn.microsoft.com/en-us/cpp/cpp/structured-exception-handling-c-cpp?view=msvc-170
[ms-try-except]: https://learn.microsoft.com/en-us/cpp/cpp/try-except-statement?view=msvc-160
[ms-c-specific]: https://learn.microsoft.com/en-us/windows/win32/devnotes/--c-specific-handler2
[ms-eh-smaller]: https://devblogs.microsoft.com/cppblog/making-cpp-exception-handling-smaller-x64
[dwarf5-pdf]: https://dwarfstd.org/doc/DWARF5.pdf
[dwarf5-page]: https://dwarfstd.org/dwarf5std.html
[lsb-ehframe]: https://refspecs.linuxfoundation.org/LSB_5.0.0/LSB-Core-generic/LSB-Core-generic/ehframechpt.html
[llvm-eh]: https://llvm.org/docs/ExceptionHandling.html
[clang-pac]: https://clang.llvm.org/docs/ReturnAddressAuthenticationHardening.html
