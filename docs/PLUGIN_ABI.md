# Plugin ABI

Three plugin kinds share one host (`src/plugins/mod.rs`): in-tree Rust
trait plugins, native shared libraries over a small C ABI
(`src/plugins/native.rs`), and native Windows IDA plugin DLLs loaded
through the Wine shim (`src/plugins/wine.rs`, `tools/wine-ida-shim/shim.c`).
Closed-source IDA C++ plugins cannot be loaded directly — their ABI is
C++-specific — so the native route uses the documented C ABI below.

Sources of truth: `src/plugins/mod.rs` (traits, `PluginContext`,
manifests), `src/plugins/native.rs` (`DcPluginVTable`, entry symbol),
`plugins/examples/sample_plugin.rs` (working native example),
`src/plugins/wine.rs` (line protocol), `tools/wine-ida-shim/shim.c`
(header comment, `plugin_t`, exported IDA-API subset).

## 1. Rust trait plugins

In-process plugins implement two traits (`src/plugins/mod.rs`):

```rust
use decompilation_craft::model::PseudoLine;
use decompilation_craft::plugins::{HexRaysPlugin, HookOutcome, IdaPlugin, PluginContext, PluginDecision};

pub trait IdaPlugin: Send + Sync {
    fn wanted_name(&self) -> &str;                 // required
    fn version(&self) -> &str { "1.0" }
    fn flags(&self) -> u32 { 0 }
    fn init(&mut self, _ctx: &PluginContext) -> PluginDecision { PluginDecision::Keep }
    fn run(&mut self, _log: &mut dyn FnMut(String)) {}
    fn take_logs(&mut self) -> Vec<String> { Vec::new() }  // Wine shim drains init logs here
    fn term(&mut self) {}
}

pub trait HexRaysPlugin: IdaPlugin {
    fn agree(&self, _ctx: &PluginContext) -> bool { true }
    fn decompile_hook(&self, _func_name: &str, _lines: &mut Vec<PseudoLine>) -> HookOutcome {
        HookOutcome::Continue
    }
}
```

`PluginDecision` is `{ Keep, Unload }` (return `Unload` from `init` to
unregister). `HookOutcome` is `{ Continue, Modified, Skip }`; mutate
`lines` in place and return `Modified` to replace the pseudocode.

Lifecycle, driven by `PluginHost` (`register_rust`, `init_all`,
`agree_all`, `run_plugin`, `run_hooks`): `init` once per database open,
`agree` gates every hook call, `run` on menu/CLI invocation (`log`
callback lines go to the host log), `term` on unload. Hooks run only
when enabled and `agree` returns `true`.

`PluginContext::from_db(&Database)` carries what hooks may read
without a second database handle: `database`, `path`, `arch`, `format`,
`isa` (strings), `functions` (count), `symbols` `(addr, name)`,
`memory` `(addr, bytes)` capped at 8 MiB total, `comments`
`(addr, text)` from instructions + DWARF line info, `xrefs`
`(from, to, type)` with type 1 = code / 0 = data, `segments`
`(start, end, perm, name)` with perm = read(4)|write(2)|exec(1),
`dbinfo` `(is64, is_be, min_ea, max_ea, entry)`, `func_ranges`
`(start, end, name)`, `heads` `(addr, len, mnemonic, operands)` capped
at 200 000 entries, `pseudocode` `(func addr, plain lines joined by \n)`
capped at 16 MiB total, and `cursor_ea` (currently always 0). The Wine
seed lines in §4 are serialisations of these fields.

Minimal trait skeleton (mirrors `src/plugins/builtins.rs`):

```rust
struct MyPlugin;
impl IdaPlugin for MyPlugin {
    fn wanted_name(&self) -> &str { "my-plugin" }
    fn version(&self) -> &str { "1.0" }
    fn run(&mut self, log: &mut dyn FnMut(String)) {
        log("[my-plugin] hello".to_string());
    }
}
impl HexRaysPlugin for MyPlugin {
    fn agree(&self, ctx: &PluginContext) -> bool { ctx.functions > 0 }
    fn decompile_hook(&self, _func: &str, lines: &mut Vec<PseudoLine>) -> HookOutcome {
        let mut changed = false;
        for l in lines.iter_mut() {
            if l.text.contains("0xDEADBEEF") { l.text.push_str(" // magic"); changed = true; }
        }
        if changed { HookOutcome::Modified } else { HookOutcome::Continue }
    }
}
// host.register_rust(Box::new(MyPlugin));
```

Builtins `magic-comments`, `string-xrefs`, and `banner` are registered
by `PluginHost::new()` via `builtins::builtin_plugins()`.

## 2. Native C ABI

### 2.1 Layout and entry symbol

A native plugin is a shared library exporting exactly one symbol:

```c
DcPlugin *decompilationcraft_plugin_entry(void);
```

returning a pointer to a static vtable. The host resolves it with
`dlopen`/`dlsym` on Unix and `LoadLibraryA`/`GetProcAddress` on Windows
(`src/plugins/native.rs`); a missing symbol, a NULL return, or an empty
`name` fails the load. Field order is the ABI — do not reorder:

```c
typedef struct DcPlugin {
    const char *name;     /* NUL-terminated, static storage; must be non-empty */
    const char *version;  /* NUL-terminated, static storage; may be "" */
    int (*agree)(const char *path, const char *arch);         /* or NULL */
    int (*run)(void);                                         /* or NULL */
    int (*decompile)(const char *func, char *buf, int cap);   /* or NULL */
    int (*term)(void);                                        /* or NULL */
} DcPlugin;
```

This is `DcPluginVTable` in `native.rs` (`#[repr(C)]`, `Option<extern "C" fn…>`
callbacks). `name`/`version` are copied out as owned strings at load;
the library must keep them (and the vtable) alive for its lifetime.

### 2.2 Callback semantics

| Slot | Return | NULL means |
|---|---|---|
| `agree(path, arch)` | `!= 0` accepts, `0` rejects | accept (`true`) |
| `run()` | any `int`; host logs `[Plugin] <name> run() -> <rc>` | logs "has no run()" |
| `decompile(func, buf, cap)` | see §2.3 | `HookOutcome::Continue` |
| `term()` | ignored | skipped |

`term`, when present, is called from `Drop` immediately before
`dlclose`/`FreeLibrary`. There is no native equivalent of Rust `init`:
native plugins get no `PluginContext` — `agree` sees only the database
path and arch string.

### 2.3 `decompile` buffer semantics

The host adapter (`HexRaysPlugin::decompile_hook` for `NativePlugin`)
prepares the buffer as follows:

- `buf` is a fresh 64 KiB zero-filled buffer; `cap` is passed as `int`.
- Input is the function's plain-text pseudocode lines
  (`PseudoLine::plain()`) joined with `\n`, copied in and truncated to
  `cap`. It is **not** NUL-terminated by the host beyond the zero fill —
  plugins must treat `cap` as the bound and find their own terminator.
- Return `< 0`: leave lines untouched → `Continue`.
- Return `>= 0`: byte length of the new text in `buf`. The host clamps
  it to `cap`, decodes lossily as UTF-8, splits on `\n`, and rebuilds
  `PseudoLine`s: leading-space count / 2 becomes the indent (capped at
  255), text is trimmed, address is cleared. An empty result (zero
  lines) is treated as `Continue`; otherwise the lines are replaced
  wholesale → `Modified`. Original token colours/addresses are lost.

So a plugin either rewrites `buf` in place and returns the new length,
or returns a negative value to pass the function through unchanged.

### 2.4 Skeletons and build

C (minimal, matches `DcPlugin` field-for-field):

```c
#include <stddef.h>
#include <string.h>

typedef struct DcPlugin {
    const char *name;
    const char *version;
    int (*agree)(const char *path, const char *arch);
    int (*run)(void);
    int (*decompile)(const char *func, char *buf, int cap);
    int (*term)(void);
} DcPlugin;

static int agree(const char *path, const char *arch) {
    (void)path;
    return arch && strstr(arch, "64") ? 1 : 0;
}
static int run(void) { return 0; }
static int decompile(const char *func, char *buf, int cap) {
    (void)func;
    if (!buf || cap <= 0) return -1;
    /* buf holds cap-bounded text; append within cap, return new length */
    size_t len = 0;
    while (len < (size_t)cap && buf[len]) len++;
    const char *note = "\n/* annotated */";
    size_t room = (size_t)cap - len, take = strlen(note);
    if (take > room) take = room;
    memcpy(buf + len, note, take);
    return (int)(len + take);
}
static int term(void) { return 0; }

static const DcPlugin plugin = {
    "sample-annotator", "1.0", agree, run, decompile, term,
};

__attribute__((visibility("default")))
const DcPlugin *decompilationcraft_plugin_entry(void) { return &plugin; }
```

```sh
cc -O2 -fPIC -shared sample_plugin.c -o sample_plugin.so
```

Rust (from `plugins/examples/sample_plugin.rs`, the reference example —
identical layout, `#[unsafe(no_mangle)]` entry):

```rust
use std::ffi::{c_char, c_int};

#[repr(C)]
pub struct DcPlugin {
    pub name: *const c_char,
    pub version: *const c_char,
    pub agree: Option<extern "C" fn(*const c_char, *const c_char) -> c_int>,
    pub run: Option<extern "C" fn() -> c_int>,
    pub decompile: Option<extern "C" fn(*const c_char, *mut c_char, c_int) -> c_int>,
    pub term: Option<extern "C" fn() -> c_int>,
}
unsafe impl Sync for DcPlugin {}

extern "C" fn agree(_path: *const c_char, arch: *const c_char) -> c_int {
    if arch.is_null() { return 0; }
    let arch = unsafe { std::ffi::CStr::from_ptr(arch) }.to_string_lossy().into_owned();
    if arch.contains("64") { 1 } else { 0 }
}
extern "C" fn run() -> c_int { 0 }
extern "C" fn decompile(func: *const c_char, buf: *mut c_char, cap: c_int) -> c_int {
    if buf.is_null() || cap <= 0 { return -1; }
    let name = if func.is_null() { "function".to_string() }
        else { unsafe { std::ffi::CStr::from_ptr(func) }.to_string_lossy().into_owned() };
    let note = format!("\n/* annotated by sample_plugin: {name} */");
    let slice = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, cap as usize) };
    let cur = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let take = note.len().min((cap as usize).saturating_sub(cur));
    slice[cur..cur + take].copy_from_slice(&note.as_bytes()[..take]);
    if cur + take < slice.len() { slice[cur + take] = 0; }
    (cur + take) as c_int
}
extern "C" fn term() -> c_int { 0 }

static PLUGIN: DcPlugin = DcPlugin {
    name: b"sample-annotator\0".as_ptr() as *const c_char,
    version: b"1.0\0".as_ptr() as *const c_char,
    agree: Some(agree), run: Some(run), decompile: Some(decompile), term: Some(term),
};

#[unsafe(no_mangle)]
pub extern "C" fn decompilationcraft_plugin_entry() -> *const DcPlugin { &PLUGIN }
```

```sh
rustc --edition 2024 --crate-type cdylib \
  plugins/examples/sample_plugin.rs -o sample_plugin.so
# load: Plugins > Load native plugin..., or
#   decompilation-craft --load-plugin ./sample_plugin.so
```

## 3. Manifests (`*.dcplugin`)

`PluginHost::load_manifests(dir)` scans one directory non-recursively
(sorted by path), reads direct entries whose extension is exactly
`dcplugin` (case-sensitive), and applies each best-effort. It returns
messages; failures are never fatal. Format (`parse_manifest`): one
`key=value` per line, split at the first `=`, keys/values trimmed,
blank lines and lines whose first non-whitespace character is `#`
skipped, later duplicate keys overwrite earlier ones, and lines
without `=` ignored silently (inline `#` is not stripped). Keys and
values are case-sensitive. Recognised keys:

| Key | Effect |
|---|---|
| `name` | Absent defaults to `unnamed` (an empty `name=` stays empty). For `kind=native` the name actually registered — and used for `enabled` — is the vtable `name` (§2), not this key. Otherwise it names the record(s) to enable/disable and is used in the returned message (§3.1). |
| `version` | Parsed into the map but never read by `load_manifests`: the registered version comes from the vtable (`native`) or the builtin trait (otherwise), never from this key. Include it for documentation only. |
| `kind` | Exact `native` loads `entry`; anything else (incl. absent, empty, or `wine` — manifests never load Wine DLLs) takes the builtin branch: records already registered under `name` are enabled/disabled and the manifest is noted. |
| `entry` | Only consulted for `kind=native`. Resolved as `dir.join(entry)` — i.e. relative to the directory passed to `load_manifests`, which is the manifest's own directory for discovered manifests; an absolute value replaces `dir` (std `Path::join`). If the key is absent the manifest is skipped silently (no message, no record); if present (even when `enabled=false`, even empty) a load is attempted. |
| `enabled` | Exact `false` (after trimming; `False`/`0`/empty/absent all enable) disables. Disabled is not unloaded: a native library is still loaded, registered and logged, then marked disabled, so `init`/`agree`/`run`/hooks skip it while it stays registered/loaded. |

Unknown keys are ignored silently.

Example (`plugins/sample.dcplugin`):

```ini
# DecompilationCraft plugin manifest.
name=sample-annotator
version=1.0
kind=native
entry=sample_plugin.so
enabled=true
```

### 3.1 Messages and failures

- Native load success: `[Plugin] loaded <vtable-name> from <manifest-path>` — emitted even when `enabled=false`.
- Builtin branch: `[Plugin] manifest <name> (<manifest-path>)` — emitted even if no record matches `name` (the enable/disable is then a no-op).
- Manifest read failure and native load failure: `[Plugin] <manifest-path>: <error>`. The native `<error>` is the `NativePlugin::load` string (`dlopen failed for <resolved-entry>`, `<resolved-entry>: missing decompilationcraft_plugin_entry`, `<resolved-entry>: entry returned null`, `<resolved-entry>: empty plugin name`, or `plugin path contains NUL`).
- Unreadable `dir` (`read_dir` fails): silently returns no messages. Malformed lines and `kind=native` without `entry`: silently skipped, as above.

## 4. Wine shim: Windows IDA plugin DLLs

`PluginHost::load_wine(path)` accepts only PE DLLs (checked by `MZ` +
`PE\0\0` sniff) and spawns the shim (`tools/wine-ida-shim`), either
directly on Windows or under `wine` (`$WINE` override) elsewhere,
passing the DLL path as `argv[1]`. The shim variant is selected by the
plugin's import DLL name — the first `ida.exe` (EA32) or `ida64.exe`
(EA64) import descriptor (case-insensitive, descriptor order), falling
back to a byte search for the `ida.exe\0`/`ida64.exe\0` strings
(earliest occurrence), then to EA64; both variants are x86-64 PEs, so
the PE machine type cannot distinguish them. Shim discovery
(`find_shim`): `$DECOMPILATIONCRAFT_IDA_SHIM` if set and existing (the
override wins over import-based selection; its width follows the file
name, `ida.exe` = EA32), else for the selected kind
`<exe-dir>/tools/wine-ida-shim/build/<name>`, `<exe-dir>/<name>`,
`tools/wine-ida-shim/build/<name>`, `<name>` (cwd-relative), where
`<name>` is `ida64.exe` or `ida.exe`.

### 4.1 Why the shim is named `ida64.exe` / `ida.exe`

IDA plugin DLLs import their API functions (`msg`, `get_bytes`, …)
from the IDA host image. Naming the shim executable after that host
image (`ida64.exe` for EA64 plugins, `ida.exe` for EA32 ones) lets the
Windows loader bind those imports to the shim's own
`__declspec(dllexport)` exports — the same trick HexCraft's X-Tension
shim uses for `XWF_*` exports (`shim.c` header). Both variants are
x86-64 PE executables built from the same `shim.c`: since IDA 7.0 both
host images are x64 PEs and only the `ea_t` width differs (`shim_ea_t`
is `unsigned long long` in EA64, `uint32_t` in the EA32 build,
`-DSHIM_EA32=1`, matching IDA <= 8.4 `ida.exe` plugins). True i386
(PE32) plugins for IDA <= 6.95 are **not** supported — the `plugin_t`
layout below is the 64-bit SDK one in both variants. Build (produces
both executables and both import libraries):

```sh
sh tools/wine-ida-shim/build.sh
# build/ida64.exe + build/libida64.a (ida64.def, LIBRARY ida64.exe)
# build/ida.exe   + build/libida32.a (ida32.def, LIBRARY ida.exe)
# manual EA32 variant:
x86_64-w64-mingw32-gcc -O2 -DSHIM_EA32=1 -o build/ida.exe shim.c
```

The shim loads the plugin with `LoadLibraryA`, resolves the standard
IDA entry export `PLUGIN_ENTRY`, and calls it expecting the 64-bit SDK
`plugin_t`:

```c
typedef struct plugin_t {
    int flags;                    /* offset 0  */
    const char *comment;          /* 8  */
    const char *help;             /* 16 */
    const char *wanted_name;      /* 24 */
    int version;                  /* 32 */
    int (__fastcall *init)(void); /* 40 */
    void (__fastcall *term)(void);/* 48 */
    void (__fastcall *run)(int);  /* 56 */
} plugin_t;
typedef plugin_t *(__fastcall *plugin_entry_t)(void);
```

Plugin skeleton (the shape the shim expects):

```c
#include <windows.h>
static int flags_ = 0;
static const char wanted[] = "my-win-plugin";
static int my_init(void) { return 0; }        /* 0 = keep, nonzero = unload */
static void my_term(void) {}
static void my_run(int arg) { (void)arg; }
static plugin_t plug = { 0, "", "", wanted, 1, my_init, my_term, my_run };
__declspec(dllexport) plugin_t *PLUGIN_ENTRY(void) { return &plug; }
```

### 4.2 Line protocol (stdin/stdout)

The shim→host direction is what `src/plugins/wine.rs` documents and
the host implements; the host→shim direction is what `shim.c:main`
parses. All lines are `\n`-terminated text.

**Shim → host:**

```
ready\t<flags>\t<version>\t<wanted_name>
log <text>                     (plugin msg()/warning()/info()/qprintf())
names-ok <n>
init-result <rc>
ran
decompile-lines                (host lines echoed back, see decompile below)
  ... raw lines ...
decompile-done
termed
error <text>
api <verb> ...                 (answered immediately, see §4.4)
```

**Host → shim** (seed phase in `WinePlugin::init`, before `init`):

```
cursor <eahex>
dbinfo <is64:0|1> <is_be:0|1> <min_ea hex> <max_ea hex> <entry hex>
seg <start hex> <end hex> <perm dec> <name...>      (one per segment)
xref <from hex> <to hex> <type dec>                 (one per xref)
func <start hex> <end hex> <name...>                (one per function)
names <n>
<addrhex> <name>                                     (n lines)
```

then the lifecycle commands: `init`, `run <arg>` (host always sends
`run 0`), `decompile <func>` followed by the function's plain-text
lines and a lone `.` terminator line, `term`, `quit`. `init` is only
sent after the shim answers `names-ok <n>`; the host waits up to 120 s
for `ready`, 30 s for `names-ok`, 60 s for `init-result`/`ran`/
`decompile-done`, 10 s for `termed`.

Seed data comes from `PluginContext` (§1): `dbinfo` from `ctx.dbinfo`,
`seg` from `ctx.segments`, `xref` from `ctx.xrefs` (type 1 = code,
0 = data), `func` from `ctx.func_ranges` (falling back to deriving ends
from consecutive symbols/segment ends when `func_ranges` is empty),
`names` from `ctx.symbols`, `cursor` from `ctx.cursor_ea`. Names in
`seg`/`func` lines are single-line sanitised (`\n`/`\r` → space).
During the seed and lifecycle phases the host keeps the in-memory
copies (`memory`, `comments`, `heads`, `pseudocode`) that answer
`api` requests synchronously.

### 4.3 Lifecycle mapping

| Host event | Wire |
|---|---|
| `WinePlugin::load` | spawn shim, read `ready …` → name/version/flags |
| `init(ctx)` | seed lines → `names-ok` → `init` → `init-result <rc>` (0 = `Keep`, else `Unload`); `log` lines collected into `take_logs()` |
| `run(log)` | `run 0` → `ran`; `log` lines forwarded to the host log |
| `agree(ctx)` | always `true` (no `agree` in the IDA `plugin_t` ABI) |
| `decompile_hook` | `decompile <func>` + lines + `.` → `decompile-lines` … `decompile-done`; see §5 for what the shim actually does with this |
| `term()` / `Drop` | `term` → `termed`, `quit`, child killed/reaped |

### 4.4 `api` verbs (shim → host, mid-call)

Exported shim functions forward to the host synchronously and block
reading one reply line (`api_roundtrip`, reply buffer 8192 bytes) —
except `decompile`/`decompile_func`, which read the `decompile_text`
header plus that many lines directly (see its table row). Replies are
`ok`, `ok <payload>`, or `ok <hex>`; an empty/`ok`-only reply means
"no data" (except `decompile_text`, where no data is `ok 0`). The host
answers inline while waiting for any lifecycle marker — `api`
requests are never queued.

| Request | Host reply | Shim export(s) |
|---|---|---|
| `api get_bytes <eahex> <len dec>` | `ok <hex>` (lowercase, truncated at segment end) or `ok` | `get_bytes`, `get_byte/word/dword/qword` (+ `get_db_*`/`get_full_*`/`get_wide_*` aliases) |
| `api ask_yn <default dec>` | `ok <default>` (echoes the default) | `ask_yn` |
| `api ask_str` | `ok` (empty string) | `ask_str` |
| `api get_cmt <eahex>` | `ok <text>` (single-line) or `ok` | `get_cmt` |
| `api set_name <eahex> <name...>` | `ok`; recorded as pending rename | `set_name`, `set_name_ex`, `set_func_name` |
| `api set_cmt <eahex> <repeat dec> <text...>` | `ok`; recorded as pending comment | `set_cmt` |
| `api insn_len <eahex>` | `ok <len dec>` or `ok 0` | `get_item_size` (fallback 4) |
| `api next_head <eahex> 1` / `api prev_head <eahex> 1` | `ok <hex>` or `ok 18446744073709551615` (`BADADDR`) | `next_head`, `prev_head` (2nd arg ignored) |
| `api insn_text <eahex>` | `ok <mnemonic>\t<operands>` or `ok` | `print_insn_mnem`, `decode_insn` |
| `api decompile_text <eahex>` | `ok <nlines>` + n lines in a single write (shim reads the header, then n lines, via `read_line`); a missing/empty entry or an unparseable EA is `ok 0` | `decompile`, `decompile_func` |

Pending renames/comments from `set_name`/`set_cmt` are drained by the
host after each function's hooks (`drain_wine_pending` in
`redecompile_with_plugins`): a rename is applied when a function starts
at that exact EA, a comment when an instruction sits there; both are
logged and are not persisted to the database file by the drain itself.

Some exports are answered locally from the seed tables without a
round-trip: `get_name`/`get_func_name` (name/func tables),
`get_func`/`getseg`/`get_segm_name`/`get_segm_by_name` (fake structs,
§5), `get_inf_is_64bit`/`get_inf_is_be`/`get_inf_min_ea`/
`get_inf_max_ea`/`get_inf_start_ip`/`get_inf_attr` (`dbinfo`),
`get_first/next_cref|dref_from|to` (`xref` table, cref = type≠0,
dref = type=0), `get_nlist_*`/`get_name_ea*` (name table),
`get_screen_ea` (`cursor` seed, else `BADADDR`), and the logging
family `msg`/`warning`/`info`/`qprintf`/`qsnprintf`/`qstrncpy`.

## 5. Honest limits

These are properties of the shipped code, verified against it — not
aspirations. Plugins that depend on the items below will misbehave.

**Wine/Hex-Rays (the big one).** Hex-Rays decompile callbacks are not
invoked by this v1 shim. `install_hexrays_callback`,
`install_decompile_callback`, `register_decompile_callback`,
`add_decompiler_callback`, and `hook_decompiler_callback` merely store
`(callback, user_data)`, return 1, and never call it. Consequently the
`decompile` wire command currently *echoes the host's lines back
unchanged*; the host then compares plain text and reports at most
`Continue`. A real hook needs the full `hexrays_plugin_t` +
callback-registration surface (see `docs/IDA_PLUGIN_COMPAT.md`).

**Fabricated `cfunc_t`.** `decompile(ea)`/`decompile_func(ea)` (the
latter aliases the former) return a pointer to a static 4096-byte
buffer, zeroed and rewritten on every successful call and reused by
the next: in EA64, `ea` (u64) at offset 0, `const char*` to the joined
pseudocode text at offset 8, line count (u64) at 16, byte length (u64)
at 24 — in the EA32 build the fabricated offsets differ (`ea` u32@0,
text*@4, line count@12, byte length@20; only the EA fields narrow, the
count/length stay u64). The shim appends `\n` after each line it reads,
so the length includes those newlines (including one after the last
line). The
backing text is a static 16384-byte buffer: the first line that would
not fit whole is copied only until 16383 bytes are stored (leaving the
last byte for the NUL) and gets no `\n`, later lines add nothing but
are still read from the wire, count at 16 keeps the header's full
line count, and
length at 24 is the truncated stored length. (Lines are read into
8192-byte buffers by `read_line`; a longer host line is split across
reads and can leave real lines to be parsed as shim commands.) The
host resolves the EA exactly, else to the containing function's start
when func ranges are seeded, else — only with no seeded func ranges —
to the nearest pseudocode EA at or below it; a miss or an empty entry
is answered `ok 0`, i.e. a non-`NULL` buffer with count 0, length 0,
and a pointer to `""`. `NULL` is returned only on protocol failure:
EOF/failure reading the header or an announced line, a non-`ok`
header, or a negative line count (on failure the old fabricated buffer
is not rewritten, though the text buffer may already have been
cleared/partially filled if failure happens mid-lines). This is a
documented minimal stub, **not** the real Hex-Rays `cfunc_t` ABI;
anything reading beyond the four fields (EA64 offsets 0–31; EA32
offsets 0–27), or holding the pointer or its text pointer across
another successful call, is undefined.

**Fake IDA structs.** `get_func`/`getseg` return one reused static
struct each (EA64: `start_ea`@0, `end_ea`@8, `flags`/`perm`@16, rest
zeroed; EA32: `end_ea`@4, `flags`/`perm`@8);
real `func_t`/`segment_t` are larger and the pointer is clobbered by
the next call. `decode_insn` writes only offsets 0/8/16/24 (EA32:
size/reserved at 4/8) of the
caller's buffer (ea, size, mnemonic ptr, operands ptr into a static
stash) and is explicitly not an `insn_t` emulation. `get_inf_attr`
answers only the `dbinfo`-seeded ids (`INF_LFLAGS` always sets
`LFLG_PC_FLAT`, `INF_IMAGEBASE`/`INF_OMIN/OMAX_EA` alias min/max);
everything else returns 0. Name/comment getters use the classic
`char*` signatures; IDA 9 `qstring*` overloads are not covered.

**Generated bodies.** Many further exports exist so imports resolve
(explicit `shim_generic` / `shim_generic_buf` / `shim_mutate` bodies in
`shim.c`; 0 `STUB_` macro uses remain). Generic bodies forward to the host
`api generic` verb; families the host does not model reply `ok 0` (or the
generic safe default) without a stub-fallback line. Semantics are not
emulated — e.g. `is_code`/`is_data`/`has_xref` answer `0` unless seeded,
and navigation stubs like `next_addr` are handled through the seeded head
table. A plugin that needs real behaviour from an unmodelled family will
silently do nothing. In the EA32 build the generated
bodies' arguments are `shim_ea_t` (32-bit), so an EA argument above
2^32 passed in a register is truncated at the shim boundary (widened
to 64-bit only for the internal `generic` wire call).

**EA width.** With the EA32 shim (`ida.exe`) selected, `WinePlugin::
init` warns through the init-log channel when the database reaches
>= 4 GiB (db max past 2^32, or any segment start/end at or past it):
exported EA params/returns narrow to 32 bits and values >= 2^32 are
truncated in the shim, although seeding and the shim's internal tables
stay 64-bit. True i386 (PE32) plugins for IDA <= 6.95 are not
supported by either variant (both are x86-64 PEs reading the 64-bit
`plugin_t`).

**Native ABI.** Limits are by design but worth stating: no `init`
hook and no `PluginContext` (only path/arch reach `agree`); the
64 KiB `decompile` buffer truncates larger functions; a rewrite loses
line addresses/colours and returns lines re-derived from plain text;
and a plugin that returns a length past the text it actually wrote
gets its zero-fill reinterpreted as pseudocode.

**General.** Plugin crashes take the host (native/Wine child) with
them — there is no sandboxing beyond the shim process boundary.
`cursor_ea` is seeded as 0, so `get_screen_ea()` returns 0 unless a
caller sets it. Manifest `version` is documentation only (§3).
