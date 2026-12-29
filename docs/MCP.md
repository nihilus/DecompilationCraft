# MCP server (Model Context Protocol)

DecompilationCraft ships a stdio [MCP](https://modelcontextprotocol.io/)
server so AI agents and editors can load binaries, browse functions and
segments, disassemble, decompile, read/search/patch bytes, manage
cross-references, rename and comment, and save `.dcproj` projects —
without starting the GUI.

The implementation is dependency-free JSON-RPC 2.0 in
[`src/mcp.rs`](../src/mcp.rs); the binary wires it in with `--mcp`
([`src/main.rs`](../src/main.rs)).

## Run

```sh
decompilation-craft --mcp
# or from a build tree:
cargo run -- --mcp
```

Transport rules:

- One JSON-RPC 2.0 message per line on **stdin**; one response per line
  on **stdout**.
- **stdout is protocol-only.** All banners, loader messages and logs go
  to **stderr**.
- The server exits cleanly at stdin EOF.
- Protocol version advertised: `2024-11-05`, server name
  `decompilation-craft`.

Quick manual smoke:

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dc_load","arguments":{"path":"./examples/wasm/add.wasm"}}}' \
  | ./target/debug/decompilation-craft --mcp
```

## MCP client configuration

Most MCP clients (Claude Desktop, Claude Code, Cursor, …) take an
`mcpServers` object. Point `command` at the built binary (or use
`cargo` with `run`):

```json
{
  "mcpServers": {
    "decompilation-craft": {
      "command": "/absolute/path/to/decompilation-craft",
      "args": ["--mcp"],
      "env": {}
    }
  }
}
```

From a Cargo build tree without installing:

```json
{
  "mcpServers": {
    "decompilation-craft": {
      "command": "cargo",
      "args": ["run", "--quiet", "--", "--mcp"],
      "cwd": "/absolute/path/to/DecompilationCraft"
    }
  }
}
```

The server does not load a file at startup; the agent calls `dc_load`
first. A file passed positionally (`decompilation-craft file.elf --mcp`)
is ignored by MCP mode — use the `dc_load` tool.

## Address arguments

Every `addr` argument accepts either:

- a JSON integer: `4194304`,
- a decimal string: `"4194304"`, or
- a hex string: `"0x400000"` (a bare string that does not parse as
  decimal also falls back to hex, e.g. `"ff00"`; digit-only strings
  are decimal, so prefix hex addresses with `0x`).

Addresses are virtual addresses in the loaded database.

## Tools

| Tool | Arguments | Returns / notes |
| --- | --- | --- |
| `dc_load` | `path` (required), `isa?`, `format?` | Loads a binary or `.dcproj` project through the same loader pipeline as the CLI (`formats::load_with`). Returns `arch`, `isa`, `format`, `entry`, segment list, function list (capped at 1000 in the summary), counts and loader `messages`. `isa`/`format` force the registry ids (e.g. `x86_64`, `aarch64`, `rv64`; `elf`, `pe`, `macho`, `raw`, `wasm`). For `.dcproj` files the forcing flags are ignored, matching the CLI. Replaces the currently loaded database. |
| `dc_list_functions` | `offset?` (0), `limit?` (100, max 1000) | `total`, paging echo, and functions sorted by address: `addr`, `end`, `name`, `size`, `prototype`, `instruction_count`. |
| `dc_get_function` | `addr` | The function containing the address (exact start or `[addr,end)`). Error `-32602` if none. |
| `dc_disassemble` | `addr`, `count?` (100, max 1000) | Listing instructions from the first instruction at/after `addr`: `addr`, `bytes` (spaced hex), `text`, `comment`, plus the containing function. Reuses the same decoded `Function.instructions` the GUI listing and `--dump-pseudocode` print. |
| `dc_decompile` | `addr`, `backend?` (default `hexrays`) | Pseudocode for the containing function. Result has `text` (newline-joined, also the MCP text content) and `pseudocode` lines. Backend ids from `dc_list_backends`; unknown id is `-32602`. |
| `dc_read_bytes` | `addr`, `len?` (16, max 65536) | `addr` (`"0x..."` echo), `len` (bytes actually read), and `hex` uppercase contiguous bytes from `Database::bytes_at` (segment-backed; short reads return fewer bytes). |
| `dc_patch_bytes` | `addr`, `hex_bytes` | Patches segment bytes in place (mirrors IDC `PatchByte`/`PatchWord`/`PatchDword`/`PatchQword` and Python `patch_bytes`). `hex_bytes` is contiguous (`"909090"`), space/comma separated (`"90 90 90"`), and accepts an optional `0x` prefix; max 65536 bytes. Returns `addr`, `segment`, `count`, `changed` and resulting `hex`. Atomic: `-32602` if the address or full range is outside a segment, or the hex is invalid; nothing is written on error. Persist with `dc_save_project`. |
| `dc_search_bytes` | `pattern`, `limit?` (100, max 1000) | Segment byte search. Pattern is space/comma separated (`"48 8B ?? 05"`) or contiguous (`"488B??05"`); `??` is a wildcard byte (a single `?` works as a whole space/comma-separated token, not inside a contiguous pair). `hex`/`bytes` are accepted as aliases for `pattern`. Matches: `{addr, segment}` plus `truncated`. |
| `dc_list_segments` | — | Segments: `name`, `addr`, `end`, `size`, `file_offset`, `executable`, `writable`. |
| `dc_rename` | `addr`, `name` | Renames the function starting exactly at `addr`, or records a data-symbol name otherwise. Uses the same write-back path as IDC (`idc_host::apply_recorded_changes`). Function and data-symbol renames persist with `dc_save_project` (data symbols serialize as `datasym` records). |
| `dc_set_comment` | `addr`, `comment` | Sets the listing comment on the instruction at `addr` (same IDC write-back path). Error if no instruction lives at that address. Persist with `dc_save_project`. |
| `dc_add_xref` | `frm`, `to`, `ty?` (20), `iscode?` | Adds a script cross-reference to `Database.extra_xrefs` (mirrors Python `add_cref`). `ty` is the IDA `fl_*`/`dr_*` code; `1..=5` are data refs (`iscode=false`), otherwise `iscode=true` unless overridden. Returns `frm`, `to`, `ty`, `iscode`, `added` (`false` when already present or derived from an instruction). Persist with `dc_save_project` (`xref` lines). |
| `dc_del_xref` | `frm`, `to`, `ty?` | Removes extra cross-references matching `(frm, to)` and, when given, `ty`; omitting `ty` removes all extra xrefs between those addresses. Returns `removed` count. Persist with `dc_save_project`. |
| `dc_list_backends` | — | All 19 decompiler backends in `decompilers::all()` order: `hexrays`, `ghidra`, `cpp`, `java`, `kotlin`, `scala`, `csharp`, `vb6`, `rust`, `swift`, `objc`, `dart`, `go`, `pascal` (also accepted as the `delphi` alias by `dc_decompile`), `ada`, `basic`, `javascript`, `fortran`, `cobol`. Works with no database loaded. |
| `dc_save_project` | `path` | Saves the current database (including renames/comments/patched segment bytes/extra xrefs) as a v3 `.dcproj` project via `project::save`. If the loaded file was a `.dcproj`, its project state (backend, view/selection, bookmarks, breakpoints, var-renames/retypes) is preserved; otherwise a default state with backend `hexrays` is written. |

Every successful `tools/call` returns both MCP `content` (one text item
with the JSON result, or the pseudocode text for `dc_decompile`) and
`structuredContent` (the same JSON object).

### Error codes

| Code | Meaning |
| --- | --- |
| `-32700` | Parse error (line was not valid JSON). |
| `-32600` | Invalid request (e.g. missing `method`). |
| `-32601` | Unknown JSON-RPC method. |
| `-32602` | Invalid tool arguments / unknown tool or backend / address not found. |
| `-32603` | Tool execution failure (file I/O, loader error). |
| `-32001` | No database loaded; call `dc_load` first. |

Messages without an `id`, and any `notifications/*` method (including
`notifications/initialized`), receive no response, as required by
JSON-RPC 2.0.

## Limitations

- **One database per process.** `dc_load` replaces the in-memory
  database; there are no session ids, multiple tabs or concurrent
  databases. Run multiple `--mcp` processes for multiple files.
- **Read/analyse surface plus simple write-back only.** Renames,
  comments, `dc_patch_bytes` and `dc_add_xref`/`dc_del_xref` mutate the
  in-memory database and are persisted through `dc_save_project`
  (`.dcproj`); there is no patched-binary export tool and no undo.
  A `.dcproj` loaded through `dc_load` keeps its
  project state (backend, view/selection, bookmarks, breakpoints,
  var-renames/retypes) for the next `dc_save_project`; a binary
  loaded directly saves with a default state (backend `hexrays`).
- **Debugger control is not exposed.** The ptrace/GDB debugger used by
  `--debug-run`/`--debug-gdb` (breakpoints, stepping, registers, memory
  while running) is intentionally not part of this MCP slice.
- **No streaming/progress:** each request is answered in one message;
  large loads/decompiles block the single stdio loop.
- **Stdio transport only**; there is no HTTP/SSE listener.
- The summary in `dc_load` lists at most 1000 functions; use
  `dc_list_functions` paging for the full set.

## Testing

```sh
cargo test --test mcp_lib -- --test-threads=1
```

`tests/mcp_lib.rs` covers the initialize/tools-list shapes,
notification handling, JSON-RPC error codes, the no-database error,
the `examples/wasm/add.wasm` load/list path, a deterministic generated
x86-64 raw-image round-trip (load → list → get → decompile →
disassemble → read → patch → search → rename → comment → save), patch
and xref error/persistence cases, and a live `--mcp` binary stdio smoke
test.
