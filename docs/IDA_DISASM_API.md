# IDA disassembly API — Wine shim catalog

Disassembly-related exports in `tools/wine-ida-shim/shim.c` (`ida64.exe`),
matched by name against:

```sh
grep -n "dllexport.*\(print_insn\|decode_insn\|get_operand\|get_item_size\|next_head\|prev_head\|get_flags\|is_code\|print_operand\|get_disasm\)" \
  tools/wine-ida-shim/shim.c
grep -n "get_disasm" tools/wine-ida-shim/shim.c tools/wine-ida-shim/ida64.def src/plugins/wine.rs
```

Snapshot (no `cargo` build run for this document):

| File | Lines | md5 |
|---|---:|---|
| `tools/wine-ida-shim/shim.c` | 15345 | `86ff6d78292ef94535fe6135dfb793e2` |
| `src/plugins/wine.rs` | 2432 | `eaf9c07f28b98911990f5a37377f0b36` |

The catalog below is authoritative for the disassembly exports at this
snapshot; the older per-export snapshot tables in `docs/IDA_API.md`
(Appendix A) and `tools/wine-ida-shim/ida_api_coverage.md` are not
recomputed to these md5s.

## Status taxonomy

| Status | Meaning here |
|---|---|
| **Forwarded verb** | Shim sends one `api <verb> ...` line (`api_roundtrip`, shim.c:601) and the host reply drives the return. The host answers from its snapshot `Session.heads` (`addr -> (len, mnemonic, operands)` + sorted `head_addrs`, seeded from `ctx.heads` at init, wine.rs:2190-2198) — so shim-side these are forwarded, host-side a seeded-table lookup. No export in the strict set answers from a shim-seeded table. |
| **Parsed shim-side** | Shim fetches `api insn_text` (or reuses its one-entry cache) and derives the answer locally; no dedicated host verb is sent. |
| **Forwarded (generic)** | Generated body calls `api generic <name> <a1hex> <a2dec>` via `shim_generic`/`shim_generic_buf` (shim.c:733-792); `generic_reply` (wine.rs:1550-1763) now answers `*flag*` (1666-1675), `*operand*` (1676-1691) and `*item*`/`*insn*`/`*instr*` (1692-1723) names from `Session.heads`, so these return real seeded flags, item sizes, mnemonics or operand text (`ok 0` with empty string on a miss), while unmatched names still reply `ok 0` and fall back to the shim's default. |
| **Forwarded (generic) → default** | Generated body sends `api generic`, but `generic_reply` has no branch yielding a non-default value for this name → `ok 0`, so the effective result is the shim's default. |
| **Default** | Generated stub body: constant return, no round-trip. |

Request EAs are sent as `%llx` (lowercase hex, no `0x`); the host parses them with
`parse_hex_addr` (optional `0x`, base 16, wine.rs:523-529). An unknown verb on the
host falls through to a bare `ok` (wine.rs:2000).

## Host verbs and reply formats (`api_reply`, wine.rs:1765-2002)

| Verb (request) | Host handler | Hit reply | Miss / bad-arg reply |
|---|---|---|---|
| `api insn_len <eahex>` | `insn_len` (1836-1845): `heads[ea].len` | `ok <len>` (decimal `u32`) | `ok 0` |
| `api insn_text <eahex>` | `insn_text` (1848-1859): `heads[ea]` mnemonic/operands, each `single_line()`d (`\n`/`\r` → space) | `ok <mnemonic>\t<operands>` (tab always present, even if operands empty) | `ok` (bare) |
| `api next_head <eahex> 1` / `api prev_head <eahex> 1` | `head_reply` (796-813): first head `>` ea / last head `<` ea over sorted `head_addrs`; the trailing `1` shim sends is ignored (only the EA token is read) | `ok <addr>` (uppercase hex, no `0x`) | `ok 18446744073709551615` (`BADADDR` decimal) |
| `api get_flags <eahex>` | `get_flags` (1894): head membership only | `ok 2048` if ea is a head | `ok 0` (incl. bad EA) |
| `api operand_value <eahex> <op>` | `operand_value` (1860-1876): `operand_at` (top-level comma split, `[]`/`{}`/`()` depth, 564) then `parse_operand_int` (571-605: first `-0x`/`0x`/decimal literal not glued to an identifier) | `ok <value>` (decimal) | `ok 0` |
| `api operand_type <eahex> <op>` | `operand_type` (1877-1893) via `operand_type_code` (781-795): `3` if token contains `[`, `1` if whole-token integer, `2` if register token, else `0` | `ok <0\|1\|2\|3>` | `ok 0` |
| `api generic <name> <a1hex> <a2dec>` | `generic_reply` (1550-1763) → `generic_ok` (1134-1143): `is_*`/`*seg*`/`*func*`/`*head*`/`*xref*`/`inf_*`/`*flag*`/`*operand*`/`*item*`+`*insn*`/`*cmt*`/`*entry*`/`*name*`/`print_*` branches over seeded tables; `set_*`/`add_*`/`del_*`/`*netnode*` rejected | `ok <dec>` or `ok <dec> <single-line trimmed string>` | `ok 0` (all other names) |
| `api patch_bytes <eahex> <hexbytes>` | `patch_bytes` (1936): applies bytes to the host snapshot | `ok 1` | `ok 0` |

Shim-side reply parsing that shapes the results below:

- `fetch_insn_len` (shim.c:917-930): `strtol` base 10 on the payload; fails on no
  reply line, unparseable payload, or `v <= 0` (so a host `ok 0` miss is a failure).
- `fetch_insn_text` (975-1001): fails only on no reply line or a reply starting
  `error`. Anything else — including the bare `ok` miss reply — is a "success"
  with empty mnemonic/operands, stashed in the static cache
  `last_insn_mnem[256]` / `last_insn_ops[1024]` / `last_insn_ea` (truncation at
  255/1023 chars), split at the first tab. The cache is reused by
  `print_insn_mnem`/`op_token_at` when the same EA was last fetched.
- `head_roundtrip` (948-954) + `parse_ea_payload` (938-946): payload skipped over
  spaces/tabs; empty or case-insensitive `BADADDR` or unparseable → `BADADDR_VALUE`;
  otherwise parsed base 16 (so the host's decimal-`BADADDR` miss reply saturates
  to `u64::MAX` via `strtoull` overflow, i.e. `BADADDR_VALUE`).
- `get_flags` (3087-3100): requires an `ok` reply and parses the payload with
  `strtoll(..., 0)` (base 0, despite the `<dec>` comment); otherwise falls back to
  `fetch_insn_text(ea) ? 2048 : 0`.

## Catalog — strict name matches (16 exports + `get_disasm` absent)

| Export (shim.c line) | Status | Mechanism / shim return |
|---|---|---|
| `get_item_size` (932) | Forwarded verb | `api insn_len`; host `ok <len>` → that size; any fetch failure → **4** |
| `next_head` (958) | Forwarded verb | `api next_head <ea> 1` → `ok <hex>`; `max_ea` ignored; miss → `BADADDR` |
| `prev_head` (963) | Forwarded verb | `api prev_head <ea> 1` → `ok <hex>`; `min_ea` ignored; miss → `BADADDR` |
| `print_insn_mnem` (1003) | Forwarded verb (+ cache) | `api insn_text`; copies mnemonic before the tab, ≤63 chars + NUL (caller buf assumed ≥64); returns copied length; NULL buf or fetch failure → `buf=""`, 0. Reuses cache if `decode_insn`/a prior fetch for the same EA stashed the text |
| `decode_insn` (1035) | Forwarded verb (+ fabricated layout) | Fetches `insn_text` then `insn_len` (both best-effort); returns the len or default 4. Writes only a fabricated 32-byte layout into the caller buffer — ea@0 (u64), size@8 (u32), reserved@12 = 0, mnemonic ptr@16, operands ptr@24, both pointing into the static stash. Explicitly **not** a real `insn_t` ABI |
| `get_operand_type` (1214) | Parsed shim-side | `op_token_at` (1070-1100) splits cached/fetched operands at top-level commas (`[]`/`()` depth only — no `{}` handling, unlike the host splitter), token into 256-byte buffer; `classify_op_token` (1154-1173): strip repeated size prefixes (`xmmword/qword/tbyte/dword/far/word/byte ptr`, case-insensitive), then `[` → 2, empty → 0, register (x86 list, `rN[d/w/b]`, `xmm/ymm/zmmN`) → 1, `[+-]?digit…` → 5, `±digit` anywhere → 4, leading alpha/`_`/`...` → 7, any digit → 5, else 0. No token → 0 |
| `get_operand_value` (1220) | Parsed shim-side | Same token; `op_token_value` (1175-1212): register → 0; else first `0x`/`0X` hex (negated if preceded by `-` at token start/space/`[`/`(`/`+`); else type-7 label trailing `_hex` (all-hex, ≥1 digit) parsed hex; else first decimal (with `-` handling); else 0. No token → 0 |
| `print_operand` (1231) | Parsed shim-side | Same token; leading space/tab trimmed, copies ≤63 chars + NUL; returns copied length; NULL buf, `n < 0`, or no token → `buf=""`, 0 |
| `get_flags` (3087) | Forwarded verb (+ fallback) | `api get_flags` → `ok <dec>` (host: 2048 iff head, else 0); non-ok/unparseable → `insn_text` fallback 2048/0 (see parsing note above — with a current host the fallback is unreachable for known/unknown EAs alike, since the verb always replies `ok …`) |
| `is_code` (3102) | Forwarded verb (derived) | `(get_flags(ea) & 2048) != 0` — FF_CODE 0x800 approximation; host flags are only ever 2048/0 |
| `get_item_size_ea` (9046) | Forwarded (generic) | Generated 4-arg body: `shim_generic("get_item_size_ea", a1, a2)`; `a3`/`a4` ignored; `a1 == 0` or miss → 0. Host `generic_reply` `*item*`+`size` branch (1692-1712) returns `ok <len>` from the head at `a1` or its containing head in `Session.heads`, `ok 0` on miss — real item/instruction size |
| `print_insn_mnem_buf` (10311) | Forwarded (generic) | Generated buffer body via `shim_generic_buf` (765-792; bufsize-first detection: `a3 > a2 && 1 ≤ a2 ≤ 4096` → EA=`a3`, cap=`a2`; else EA=`a2`, cap 64; copy limit bufsize−1 or 63). Host `generic_reply` `*insn*`+`mnem` branch (1692-1718) returns `ok <mnem.len()> <single_line(mnem)>` for the head at EA or its containing head; copies the real mnemonic and returns the copied length (`ok 0 ""` → `""`, 0 on miss) |
| `print_operand_buf` (10318) | Forwarded (generic) | Same buffer body with name `print_operand_buf`; host `generic_reply` `*operand*` branch (1676-1691) treats `a2` (= cap, 64 unless bufsize-first) as the operand index and returns `ok <type_code> <operand_at(operands, cap)>`, so the copied text is the real operand when `cap` is a valid index and `""` / 0 otherwise (always `""` / 0 at the default cap 64) |
| `decode_insn_ex` (10488) | Forwarded (generic) → default | Generated 4-arg body `shim_generic("decode_insn_ex", a1, a2)` — now sends a round-trip, unlike a constant stub; host `generic_reply` `*insn*` branch (1692-1723) falls through to `ok 0 ""`, so always returns 0 |
| `get_flags_by_size` (13028) | Forwarded (generic) | Generated scalar body `shim_generic("get_flags_by_size", a1, a2)`; host `generic_reply` `*flag*` branch (1666-1675) replies `ok 2048` iff `a1` is a head, else `ok 0` (same seeded head-membership value as `api get_flags`); `a1 == 0` or miss → 0 |
| `get_flags_ex` (13035) | Forwarded (generic) | Same, name `get_flags_ex` → real head flag 2048 or 0 |
| `get_disasm` | **absent** | No match in `shim.c`, `ida64.def`, or `wine.rs`. Closest name, `generate_disasm_line` (shim.c:4573, default stub → 0), does not match the grep and is not a disassembly-text export |

Counts: forwarded verb 7 (`get_item_size`, `next_head`, `prev_head`,
`print_insn_mnem`, `decode_insn`, `get_flags`, `is_code derived`), parsed
shim-side 3, forwarded-generic yielding seeded values 5
(`get_item_size_ea`, `print_insn_mnem_buf`, `print_operand_buf`,
`get_flags_by_size`, `get_flags_ex`), forwarded-generic→default 1
(`decode_insn_ex`), default 0, shim-seeded 0.

### Host `operand_*` verbs are dead handlers

`wine.rs` still implements `api operand_value` / `api operand_type` (and its
header comment lists them, wine.rs:25-26), but **no shim code sends them**
(`grep "api operand_" shim.c` → 0 hits): `get_operand_type`/`get_operand_value`
parse `insn_text` locally instead. The unused host numbering also differs from
the shim's: host `operand_type_code` is 3=memory / 1=immediate / 2=register,
shim `classify_op_token` is 2=memory / 5=immediate / 1=register (plus 4 and 7,
which the host never emits). Replies quoted above for completeness only.

## Adjacent delegates (name does not match the grep; body calls a catalogued export)

| Export (shim.c line) | Status | Mechanism |
|---|---|---|
| `get_full_flags` (3101) | Forwarded verb | Alias: `return get_flags(ea);` (dedicated `api get_flags` + same fallback) |
| `is_data` (3103) | Forwarded verb (derived) | `!is_code(ea) && get_item_size(ea) > 0`; since `get_item_size` never returns ≤0 (fallback 4), this is effectively `!is_code` locally and costs two round-trips |
| `create_insn` (3501) | Forwarded verb | Zeroes `get_item_size(ea)` bytes via `api patch_bytes <ea> <hexzeros>` (`shim_forward_zero_bytes` → `shim_forward_patch_bytes`, shim.c:3485/3025); returns 1 iff reply is `ok` (host: `ok 1`/`ok 0`), 0 for size 0/alloc failure. No IDB item is created host-side — only a byte patch |
| `get_data_elsize` (1262) | Forwarded verb | `(unsigned long long)get_item_size(ea)` |
| `get_item_head` (3455) | Forwarded verb (composite) | `prev_head` then `next_head(prev)` via `head_roundtrip`; `prev == BADADDR` → ea itself; else ea if `next == ea` else prev |

## Caveats

- All amounts above are snapshot-pinned; `shim.c` has been edited in parallel
  before (cf. `docs/IDA_API.md` snapshot note) — re-run the greps after any edit.
- `decode_insn`'s fabricated layout and the operand type/value classifications
  are documented approximations in the shim header (shim.c:192-248), not IDA
  `insn_t` / operand semantics.
- The bare-`ok`-is-success behaviour of `fetch_insn_text` means a text miss is
  indistinguishable from a hit with empty mnemonic/operands shim-side; the
  user-visible effect is empty strings / 0 lengths, except in the `get_flags`
  fallback noted above.
