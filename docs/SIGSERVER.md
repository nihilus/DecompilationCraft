# SigServer: shared teams, users, IPv4/IPv6

`src/signatures/sigclient.rs` (SigClient) and `src/signatures/sigserver.rs` (SigServer)
(server) implement a best-effort SigClient/SigServer signature
lookup service with **shared team databases**, **personal user
overrides**, a global `public` database, and dual-stack IPv4/IPv6
listening. Framing, storage and hashing use only the Rust standard
library; TLS uses the crate's existing `rustls` (`ring`) dependency and
token comparison uses `subtle` on fixed-size digests. No wire parity
with any closed Hex-Rays or Ghidra server is claimed.

## Wire protocol (backward compatible)

Frame (`LUM1` request, `LUMR` response, shared with `sigclient.rs`):

```text
magic[4] | payload_length u32le | payload[payload_length]
```

* **Legacy request**: payload is exactly the 32-byte SHA-256 digest
  (`sigclient::function_hash`). The server maps it to team `public`,
  user `anonymous`, no token; it is refused with `AUTH` when a shared
  token or a `public` team token is configured. Response is the common
  response layout below: status `0` (no match, count 0) or `1`
  (matches follow). Existing `DECOMPILATIONCRAFT_SIGCLIENT` usage sends
  this frame, so nothing changes for existing clients.
* **Extended request (`LX1`)**, sent only when `user`, `team` or
  `token` is configured on the client:
  `digest[32] | b"LX1\0" | op:u8 | team(u16len+utf8) |
  user(u16len+utf8) | token(u16len+utf8) | extra`.
  Ops: `1` lookup, `2` register (shared team write), `3` list,
  `4` ping, `5` register personal override. Register `extra` =
  `name`, `signature` (prototype), `metadata`, each `u16len+utf8`.
* **Responses** retain the `LUMR` layout:
  `status:u8 | count:u32le | count * (name_len:u32le, name,
  proto_len:u32le, proto)`. Status `0` is "no match" (count 0);
  status `1` is "matches follow" (count >= 1); status `2`
  (`STATUS_ERROR`) carries one record whose `name` is a machine-readable
  error code (`AUTH`, `BAD_REQUEST`, `NAMESPACE`, `FULL`, `IO`) and
  whose `signature` is the detail. Extended callers use
  `sigclient::parse_status_payload`, while the legacy
  `sigclient::parse_response_payload` rejects status `2`.

## Shared storage and precedence

`--sigserver-db DIR` (default `sigserver-db`) holds:

```text
DIR/public.jsonl                  global public DB
DIR/teams/<team>.jsonl            ONE shared DB per team
DIR/users/<team>/<user>.jsonl     personal overrides
DIR/tokens.jsonl                  optional {"t":"team","k":"token"} team tokens
```

Each line is `{"d":"<64 hex digest>","n":"<name>","s":"<prototype>","m":"<metadata>"}`.
Team and user names are ASCII `[A-Za-z0-9_.-]`, 1–64 bytes, no `.`/`..`
components, and are path-validated before use. Registration defaults
to `Scope::Team`: every user in a team appends to **the same**
`<team>.jsonl`, so one member's upload is immediately visible to all
other members. `Scope::User` writes a personal override for one named
user. All listeners and connections share one `Arc<SignatureStore>`
guarded by `RwLock`; each stored record line (including its trailing
newline) is written with one `write_all` call to an `O_APPEND` file
under a mutex and an advisory `create_new` lockfile (`*.jsonl.lock`,
2 s timeout, 10 s stale lock) for cross-process safety. std has no
`flock`, so this lock is advisory only. Registration and DB loading
enforce the same caps: at most `MAX_MATCHES` records per digest and
`MAX_ENTRIES_PER_NAMESPACE` unique entries plus `MAX_NAMESPACE_BYTES`
per file; loaded records are revalidated for field caps and control
characters.

**Lookup precedence for a digest: personal user DB > shared team DB >
global `public` DB.** The first namespace containing entries for the
digest wins and lower-precedence matches are suppressed (a personal
override replaces the team answer for that key, rather than merely
sorting first).

## CLI and environment

```sh
# Headless server on one IPv4 address (default 127.0.0.1:8765)
decompilation-craft --sigserver-serve 0.0.0.0:8765 --sigserver-db /srv/sigserver

# Dual-stack on :: (Linux: accepts IPv4 and IPv6 clients on one socket)
decompilation-craft --sigserver-serve --sigserver-bind :: --sigserver-db /srv/sigserver

# Two explicit listeners sharing the same store (works on any OS)
decompilation-craft --sigserver-serve --sigserver-bind 127.0.0.1:8765,[::1]:8765 \
    --sigserver-db /srv/sigserver --sigserver-token 'shared-secret'

# Register into the DB directly (KEY is text or 0x-prefixed hex bytes;
# SIG is optional and defaults to an empty prototype)
decompilation-craft --sigserver-add 'int foo(void)' foo 'int foo(void)' \
    --sigserver-db /srv/sigserver --sigserver-team teamT --sigserver-user alice
decompilation-craft --sigserver-add 0x554889e553c3 team_fn '' \
    --sigserver-db /srv/sigserver --sigserver-team teamT --sigserver-personal --sigserver-user bob
decompilation-craft --sigserver-add 0x554889e553c3 team_fn \
    --sigserver-db /srv/sigserver --sigserver-team teamT

# TLS mode: PEM certificate chain + PKCS#8 PEM private key (both required)
decompilation-craft --sigserver-serve --sigserver-bind :: --sigserver-db /srv/sigserver \
    --sigserver-cert /srv/sigserver/server.pem --sigserver-key /srv/sigserver/server.key
# Matching TLS client (verified against system roots plus custom CA):
DECOMPILATIONCRAFT_SIGCLIENT=server.example:8765 DECOMPILATIONCRAFT_SIGCLIENT_TLS=1 \
    DECOMPILATIONCRAFT_SIGCLIENT_CA=/srv/sigserver/ca.pem \
    DECOMPILATIONCRAFT_SIGCLIENT_TEAM=teamT DECOMPILATIONCRAFT_SIGCLIENT_USER=alice \
    decompilation-craft --dump-pseudocode target.bin
```

`--sigserver-serve [BIND]` also accepts `BIND` as a positional value,
or `--sigserver-bind ADDR`; comma-separated bind specs each get their
own accept loop sharing one store. `[::]` is probed for IPv4
reachability at bind time: on an IPv6-only OS with no separate IPv4
listener, bind fails with a message explaining the options (`0.0.0.0`,
`net.ipv6.bindv6only=0`, or two listeners). `--sigserver-token TOKEN`
may instead be supplied as `DECOMPILATIONCRAFT_SIGSERVER_TOKEN`; the
flag wins over the environment and an empty value counts as unset.

`--sigserver-add KEY NAME [SIG]` accepts two or three positionals (a
missing `SIG` stores an empty prototype); any other count is a usage
error. With `--sigserver-personal` and a named `--sigserver-user`, it
writes a personal override instead of the shared team entry.

Exit codes: `--sigserver-add` exits `0` on success, `2` for a wrong
positional count (with usage on stderr), and `3` for a DB load or
registration failure. `--sigserver-serve` exits `3` on DB, TLS or bind
configuration failure and otherwise runs until signalled. As with every
mode, `--help` exits `0` and argument errors exit `2`.

Client environment (read by `sigclient::config_from_env`, used by the
loader in `src/formats/mod.rs`):

| Variable | Meaning |
| --- | --- |
| `DECOMPILATIONCRAFT_SIGCLIENT` | `host` or `host:port` (default port 80); unset, empty, `0`, `off`, `no`, `none`, `false` disables lookup |
| `DECOMPILATIONCRAFT_SIGCLIENT_TIMEOUT_MS` | timeout override (ms), clamped to 30 000 |
| `DECOMPILATIONCRAFT_SIGCLIENT_USER` | user name (default `anonymous`) |
| `DECOMPILATIONCRAFT_SIGCLIENT_TEAM` | team name (default `public`) |
| `DECOMPILATIONCRAFT_SIGCLIENT_TOKEN` | shared / team token |
| `DECOMPILATIONCRAFT_SIGCLIENT_TLS` | `1`/`true`/`yes`/`on` enables verified TLS (rustls + `ring`); never downgrades to plaintext |
| `DECOMPILATIONCRAFT_SIGCLIENT_CA` | PEM CA certificate trusted in addition to system roots |
| `DECOMPILATIONCRAFT_SIGCLIENT_SERVER_NAME` | expected certificate name (defaults to `host`) |

Setting any of `_USER`, `_TEAM`, `_TOKEN` switches the client to the
`LX1` extended lookup frame. Leaving all three unset sends the
original 32-byte frame. With TLS enabled, the same framed exchange
runs inside a verified rustls connection; certificate and hostname
verification are always enforced and TLS failures are fatal (no
plaintext fallback). `SigMatch` and the `lookup` /
`lookup_normalized` / `lookup_digest` APIs are unchanged.

## Authentication (subset)

With no `--sigserver-token`/`DECOMPILATIONCRAFT_SIGSERVER_TOKEN` and
no `tokens.jsonl`, requests are unauthenticated (lab/default). With a
shared token, every request must carry that token in the `LX1` token
field (legacy 32-byte requests are refused with `AUTH`, since they
cannot carry a token). `tokens.jsonl` entries grant a team-scoped
token; matching either that team token or the shared token
authenticates the request. When a `public` team token is configured,
legacy 32-byte requests are also refused with `AUTH` so they cannot
bypass authentication for the public DB; use `LX1` with team `public`
and the token instead. Tokens are compared in constant time by
hashing both with SHA-256 and comparing the fixed-size digests with
`subtle`. Tokens travel inside the frame, so use TLS if the network is
not trusted. This is a shared secret — no per-user password hashing,
no account management, and no per-user ACLs.

## Limits and residuals

* Reuses `sigclient.rs` caps (`MAX_FRAME_BYTES` 64 KiB, `MAX_MATCHES`
  1024 per digest/response, `MAX_NAME_BYTES` 4096,
  `MAX_PROTOTYPE_BYTES` 8192), plus `MAX_METADATA_BYTES` 1024,
  50 000 entries and 8 MiB per namespace; PEM files (server cert/key
  and client CA) are capped at `MAX_PEM_BYTES` (1 MiB) while reading,
  before full allocation. A response that would exceed
  `MAX_FRAME_BYTES` becomes a status-2 `IO` error record.
* `max_workers` (default 16) is a **global** cap across all listeners
  of one server. Each connection also has per-read/per-write timeouts
  (default 5 s) and an overall monotonic deadline covering TLS
  handshake plus request read/response write; the default total bound
  is `timeout_ms * 4`, configurable via `ServerOptions::total_timeout_ms`,
  so a slow-trickle client cannot hold a worker forever. TLS records
  are read in <= 18 KiB chunks with a 256 KiB per-connection I/O budget.
* TLS uses `rustls` 0.23 with `ring`, system roots + `webpki-roots`
  fallback + optional custom CA, TLS 1.2/1.3, full certificate and
  hostname verification, and `subtle` constant-time token comparison
  over SHA-256 digests.
* No mTLS client certificates, no OCSP/CRL, no TLS 1.2-only legacy
  peer workarounds, no Ghidra Java server or Hex-Rays wire
  parity, no remote replication between servers, no per-user ACLs
  beyond namespace separation and team tokens. Automatic live reload
  is not implemented: `SignatureStore::reload` reloads from disk, but
  `--sigserver-serve` has no signal/command hook for it, so restart the
  server after external DB edits.
