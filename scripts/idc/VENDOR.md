# Vendored IDC scripts

Real-world IDC scripts copied verbatim (only a header comment block is
prepended: source URL, licence, copyright line, compat status) from
GitHub repositories whose licence was read in full and is
MIT / Apache-2.0 / BSD / CC0-public-domain. GPL, LGPL, AGPL, WTFPL and
unlicensed repositories were excluded.

## Survey method (gh evidence)

- `gh search repos "ida-scripts"` → `maiyao1988/IDAScripts` (no licence,
  excluded), `nihilus/IDA-IDC-Scripts` (no licence file —
  `gh api repos/nihilus/IDA-IDC-Scripts/license` → 404, excluded despite
  the richest .idc collection), `cra0/ida-scripts` (MIT),
  `sam-b/ida-scripts` (Unlicense, but Python-only — no .idc files),
  `tboox/vm86` (Apache-2.0), `iZsh/IDA-Python-Scripts` (GPL-3.0, excluded).
- `gh search repos "IDA IDC scripts"` → additionally
  `gheorghe-crihan/IDC` (BSD-2-Clause, read in full),
  `BhaaLseN/map2idc` and `gdbinit/fixobjc` (no licence, excluded).
- `gh api search/code?q=extension:idc+<API>` for `NextHead`, `MakeComm`,
  `GetDisasm`, `NextFunction`, `AddStruc`, `set_cmt` → candidates checked
  by licence API: `csnover/ida-misc` (CC0-1.0 via `LICENSE.md`, picked),
  `lunixbochs/patchkit` (MIT text in LICENSE but its only .idc is
  17 lines — too trivial, skipped), `v0s/plus22` (MIT, 16-line .idc,
  skipped), `lordhoto/macloader` (GPL-3.0, excluded),
  `radareorg/radare2-extras` (LGPL-3.0, excluded),
  `SapphireServer/ffxiv-ida-scripts` (WTFPL, excluded),
  `HexRaysSA/ida-sdk` (MIT, `pilot.idc` is an SDK loader sample, skipped),
  `simeonpilgrim/nikon-firmware-tools`, `snare/ida-efiutils`,
  `DFHack/df_misc`, `tomsons26/tomsons_RE_scripts`,
  `pod2g/ios_stuff` (no licence file, excluded).
- Shallow clones of candidates: `/tmp/opencode/idc-vendor/`
  (`IDA-IDC-Scripts`, `ida-scripts`, `ida-scripts-cra0`, `IDC`,
  `map2idc`, `IDAScripts`, `vm86`, `fixobjc`, `ida-misc-csnover`,
  `patchkit-lunixbochs`, `plus22-v0s`).

## Vendored scripts

| File | Origin | Licence (read) | Exercises |
| --- | --- | --- | --- |
| `vm86_export_func.idc` | https://github.com/tboox/vm86/blob/master/idc/export_func.idc | Apache-2.0 (`LICENSE.md`; Copyright 2014-2017 TBOOX Open Source Group) | function export: `GetFunctionName`, `FirstFuncFchunk`, `FindFuncEnd`, `GenerateFile`, `AskFile`, `fopen` |
| `vm86_export_data.idc` | https://github.com/tboox/vm86/blob/master/idc/export_data.idc | Apache-2.0 (same) | string-offset xref walk: `strstr`/`substr`/`strlen`, `LocByName`, `GetFlags`, `Name`, `NextHead` |
| `cra0_vtbl_print.idc` | https://github.com/cra0/ida-scripts/blob/master/scripts/misc/vtbl_print.idc | MIT (`LICENSE`; Copyright (c) 2022 Cra0) | vtable listing: `Qword`, `Name`, `Demangle`, `SetStatus`, `ScreenEA` |
| `cra0_apply_vtables.idc` | https://github.com/cra0/ida-scripts/blob/master/scripts/cvdf_importer/apply_vtables.idc | MIT (same) | renaming + comments: `MakeName`, `MakeComm`, file parsing with `strstr`/`substr`/`atol`/`xtol` |
| `gheorghe-crihan_elf.idc` | https://github.com/gheorghe-crihan/IDC/blob/master/elf.idc | BSD-2-Clause (`LICENSE`; Copyright (c) 2016, Gheorghe Crihan) | structuring: `AddEnum`, `AddConstEx`, `SetEnumBf`, `AddStrucEx`, `AddStrucMember`, `GetEnum`, `GetStrucIdByName` |
| `csnover_copy_struct_to_struct.idc` | https://github.com/csnover/ida-misc/blob/master/generic/copy_struct_to_struct.idc | CC0-1.0 (`LICENSE.md`, public-domain dedication; no copyright line) | structuring/comments: `AskStr`, `GetStrucIdByName`, `substr`, `Warning` |

Locally written examples (`fib.idc`, `functions.idc`, `heads.idc`,
`loops.idc`, `rename_all.idc`, `rename_demo.idc`, `pic_demo.idc`) are not
vendored and are not covered here.

## How they were tested

Binary: `target/debug/decompilation-craft` did not exist (target/
cleaned). Rebuilt with the cargo lock free into a private target dir
(removed after the runs; see below for the exact result):

```sh
CARGO_TARGET_DIR=/tmp/opencode/idcvendor-target cargo-1.97 build --locked --offline
BIN=/tmp/opencode/idcvendor-target/debug/decompilation-craft
$BIN --idc scripts/idc/<script>.idc            # demo database
$BIN --idc scripts/idc/<script>.idc --file /tmp/opencode/sample
```

Verbatim runs are what matters, but every vendored script also fails
for two interpreter-wide reasons before any script logic runs:

1. `#include <idc.idc>` / `#include "idc.idc"` — the lexer has no
   preprocessor handling (`unexpected character '#'`).
2. IDA invokes `main()` when an IDC file defining it is run (F2 /
   Script File); our interpreter only runs top-level statements, so a
   `static main() {...}` file with no top-level call is a no-op.

To reach the per-script host/core gaps behind those two, shimmed copies
were also run from `/tmp/opencode/idc-shim/` (not vendored): `#include`
lines removed, `main();` appended, and a `-deep` variant additionally
prepending the IDA predefined variables our interpreter does not seed
(`BADADDR = -1; here = ScreenEA();`). Shimmed results below are labelled
as such; they do not change the vendored files.

## Results

<!-- filled in from the actual runs before landing -->

**Unverified-run.** The private-target build
(`CARGO_TARGET_DIR=/tmp/opencode/idcvendor-target cargo-1.97 build
--locked --offline`, started 15:32) was still compiling dependencies
when landing was forced; it was stopped and the private target dir
deleted, so no binary existed to run. Exact commands that remain to
run (demo db, then sample):

```sh
CARGO_TARGET_DIR=/tmp/opencode/idcvendor-target cargo-1.97 build --locked --offline
BIN=/tmp/opencode/idcvendor-target/debug/decompilation-craft
for s in vm86_export_func vm86_export_data cra0_vtbl_print cra0_apply_vtables gheorghe-crihan_elf csnover_copy_struct_to_struct; do
  echo "== $s demo";   timeout 60 $BIN --idc scripts/idc/$s.idc; echo "rc=$?"
  echo "== $s sample"; timeout 60 $BIN --idc scripts/idc/$s.idc --file /tmp/opencode/sample; echo "rc=$?"
  echo "== $s shim";   timeout 60 $BIN --idc /tmp/opencode/idc-shim/$s.idc; echo "rc=$?"
  echo "== $s deep";   timeout 60 $BIN --idc /tmp/opencode/idc-shim/${s}-deep.idc; echo "rc=$?"
done
rm -rf /tmp/opencode/idcvendor-target
```

The classifications below are **predicted from source inspection**
(lexer, `run_internal`, and host match arms read directly), not from
observed runs; the shim copies in `/tmp/opencode/idc-shim/` are
prepared for the commands above.

| Script | Verbatim (predicted) | Shimmed (predicted) | Class / residual |
| --- | --- | --- | --- |
| `vm86_export_func.idc` | FAIL at `#include "idc.idc"` lexer error; `main()` never auto-called | shim: `here`=0 → `GetFunctionName`="" → `Warning` → early return. deep (`here=ScreenEA()`): `AskFile`="" , `filename == 0` false (string/int semantics diff), then `fopen` unknown host function | core: `#include`, auto-main, `here`, `""==0`; host missing: `fopen`/`fclose`, `GenerateFile` |
| `vm86_export_data.idc` | FAIL at `#include` | FAIL at first `main()` line: `GetFlags` unknown host function (`isData`/`isUnknown`/`SetFlags` likewise) | host missing: flags model, `fopen`, `GenerateFile`; `LocByName`/`Name`/`strstr`/`substr` now present |
| `cra0_vtbl_print.idc` | FAIL at `#include <idc.idc>` | loops printing vtable entries until fuel limit: `Name(garbage)` returns `sub_*` fallback, never `""`, so the script's break never fires; `BADADDR` reads 0 (unknown var) | semantics diff: `Name`(unnamed)=`""` in IDA vs `sub_*` here; core: `BADADDR` predefined |
| `cra0_apply_vtables.idc` | FAIL at `#include <idc.idc>` | FAIL at parse: slice syntax `str[i+1:]`, `s[0:3]` unsupported | core: slice syntax, `#include`, auto-main; host missing: `fopen`/`readstr`/`fprintf`. `MakeName`/`MakeComm` aliases added but unreached |
| `gheorghe-crihan_elf.idc` | FAIL at `#include <idc.idc>`; no-op without auto-main | PASS expected: `AddEnum`/`AddStrucEx` registry + `AddConstEx`/`SetEnumBf`/`AddStrucMember`/`GetEnum`/`GetStrucIdByName` added | definitions kept in host memory for the run only (Database has no type registry) |
| `csnover_copy_struct_to_struct.idc` | FAIL at `#include <idc.idc>`; no-op without auto-main | PASS expected: `AskStr("")` → `GetStrucIdByName("")`=-1 → `Warning("Nothing to do")` → return | struct member APIs unimplemented and unreached on this path |

## Host/core gaps fixed while testing

In `src/scripting/idc_host.rs` (Database host, straightforward
`Ask*`/`get_*`-style additions and aliases only):

- Aliases: `Name` (= `get_name`), `GetDisasm` (= `get_disasm`),
  `MakeName`/`MakeNameEx` (= `set_name`), `MakeComm` (= `set_cmt`),
  `FirstFuncFchunk` (= `get_func`), `SegStart`/`SegEnd`
  (= `get_segm_start`/`get_segm_end`).
- New: `LocByName` (reverse name lookup over pending renames,
  functions, data symbols, imports; `-1` when absent), `AskFile`
  (headless cancel → `""`), `FindFuncEnd`, `NextFunction`, `MinEA`,
  `MaxEA`.
- Enum/struct registry kept in the host for the run (Database has no
  type registry to persist into): `AddEnum`, `AddConstEx`, `SetEnumBf`,
  `GetEnum`, `AddStrucEx`, `GetStrucIdByName`, `AddStrucMember`.
  Member-level operations are not modelled.
- Cosmetic stubs, documented at the call site: `Demangle` returns the
  name unchanged (no demangler wired; scripts fall back to the raw
  name), `GetLongPrm`/`GetShortPrm` return 0 (INF_* not modelled),
  `SetStatus` is a no-op returning 1.

In `src/scripting/idc.rs` (core), one missing builtin:
`Warning(fmt, ...)` added to the `msg`/`Message` output family.
(`strlen`/`substr`/`strstr`/`atol`/`xtol`/`ltoa` core builtins already
existed in HEAD and needed no work.)

## Remaining gaps (documented, not fixed here)

- Core: `#include` skipping, auto-invocation of `main()`, predefined
  variables (`BADADDR`, `here`, `INF_*`, `SN_NOWARN`, … read as 0),
  string slice syntax `s[i:j]` / `s[i:]` (used by
  `cra0_apply_vtables.idc`, `cra0_apply_signatures.idc` upstream).
- Host semantics: `get_name`/`Name` returns a `sub_*` fallback for
  unnamed addresses where IDA returns `""` (breaks the vtable loop
  termination condition); string/int equality (`"" == 0` is false
  here, treated as true by several scripts' cancel checks).
- Host APIs not implemented (bigger than a trivial `get_*`):
  file I/O (`fopen`/`fclose`/`fprintf`/`readstr`), `GenerateFile`,
  the `GetFlags`/`isData`/`isUnknown`/`SetFlags` flags model, and
  struct member operations (`GetMemberName`, `SetMemberName`,
  `GetStrucSize`, …).
