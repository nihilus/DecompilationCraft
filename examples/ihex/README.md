# Intel HEX example: `hello.hex`

Intel HEX has no comment syntax, so the explanation lives here instead of
in the file; `hello.hex` is pure records (`:LLAAAATT[DD..]CC`, checksum =
two's complement of the sum of all preceding bytes).

| Record | Meaning |
|---|---|
| `:020000040804EE` | Type 04, extended linear address `0x0804` → base `0x08040000` |
| `:04800000554889E571` | Data at `0x8000`: `55 48 89 E5` |
| `:05800400B82A00000095` | Data at `0x8004`: `B8 2A 00 00 00` |
| `:028009005DC355` | Data at `0x8009`: `5D C3` |
| `:00000001FF` | Type 01, EOF |

Reconstructed at `0x08048000` (11 bytes, x86-64):

```asm
08048000  push rbp              ; 55
08048001  mov  rbp, rsp         ; 48 89 E5
08048004  mov  eax, 42          ; B8 2A 00 00 00
08048009  pop  rbp              ; 5D
0804800A  ret                   ; C3
```

The ihex loader (`src/formats/ihex.rs`) assumes x86_64, loads this as one
`ROM` segment, and — with no type 03/05 start record — defaults the entry
to the lowest region, so the function is `start` at `0x08048000`.

## Loading

```sh
target/debug/decompilation-craft --dump-pseudocode examples/ihex/hello.hex
target/debug/decompilation-craft examples/ihex/hello.hex   # GUI
cargo-1.97 run -- --dump-pseudocode examples/ihex/hello.hex  # if not built yet
```

Expect a `start` function whose listing contains `push`/`mov`/`pop`/`ret`.
