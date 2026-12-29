# WebAssembly example: `add.wasm`

Minimal hand-built module (60 bytes, `\0asm` + version 1, all section
sizes unsigned LEB128):

| Offset | Section | Content |
|---:|---|---|
| 0 | header | `\0asm`, version `01 00 00 00` |
| 8 | type (1), 11 bytes | vec(2): type 0 = `() -> i32`, type 1 = `(i32, i32) -> i32` |
| 21 | function (3), 2 bytes | vec(1): func 0 uses type 1 |
| 25 | export (7), 7 bytes | `"add"`, func kind 0, index 0 |
| 34 | code (10), 9 bytes | vec(1), body size 7 |
| 45 | custom (0), 13 bytes | `"name"` section, function-names `{0: "add"}` |

Code body: locals vec = 0, then the expression

```
20 00   local.get 0
20 01   local.get 1
6A      i32.add
0B      end
```

The custom `name` section is non-semantic but is what the loader
(`src/formats/wasm.rs`) reads the function name from when present
(otherwise the function would be `func$0`); the export section is the
semantic `"add"` export. Prototype shown by the loader:
`func add(i32, i32) -> i32`. Code bodies are addressed by file offset,
so the function's address is its body offset in this file.

## Loading

```sh
target/debug/decompilation-craft --dump-pseudocode examples/wasm/add.wasm
target/debug/decompilation-craft examples/wasm/add.wasm   # GUI
cargo-1.97 run -- --dump-pseudocode examples/wasm/add.wasm  # if not built yet
```

Expect a function named `add` whose listing is
`local.get 0` / `local.get 1` / `i32.add` / `end`.
