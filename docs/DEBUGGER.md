# Debugger

The debugger backends, dispatch, CLI modes and GUI controls, derived from
the code in `src/debuggers/debugger.rs`, `src/debuggers/debugger_linux.rs`, `src/debuggers/debugger_win.rs`,
`src/debuggers/debugger_macos.rs`, `src/debuggers/debugger_stub.rs`, `src/debuggers/debugger_gdb.rs`,
`src/main.rs` (`run_debug` / `run_debug_gdb`) and `src/gui/app.rs`. Function
names and `cfg` gates below were verified by grep against those files;
where a file header carries its own status line, that status is quoted.

Attach-to-running-process exists as a library API: `Debugger::attach`
on the Linux, Windows and macOS native backends (other platforms report
unsupported), exposed in the GUI as **Attach by PID...**; there is no
headless attach mode. Every other path either spawns a new child itself
(native launch) or connects to an already running/stopped GDB stub
over TCP.

## Backend selection (`src/debuggers/debugger.rs`)

`debugger.rs` picks exactly one native backend at compile time by
`target_os` (lines 9-20) and exposes it as `imp`:

| `target_os` | Module | Mechanism |
|---|---|---|
| `linux` | `debuggers/debugger_linux.rs` | ptrace |
| `windows` | `debuggers/debugger_win.rs` | Win32 Debug API |
| `macos` | `debuggers/debugger_macos.rs` | Mach (best effort, see below) |
| anything else | `debuggers/debugger_stub.rs` | stub — every operation errors |

The portable GDB Remote Serial Protocol (RSP) client
(`src/debuggers/debugger_gdb.rs`, module `debugger_gdb`) is available on every
platform, including ones where the native backend is the stub. This is
the one exception to "no backend on this platform": `--debug-gdb` and
the GUI's QEMU connect still work with the stub native backend compiled
in.

The public type `debugger::Debugger` wraps an internal enum:

```rust
enum Backend {
    Native(imp::Debugger),
    Gdb(GdbState { stub, last_regs, breakpoints, conditions, threads_cache, step_over_target }),
}
```

- `Debugger::launch(exe, args, expected_base)` constructs the native
  backend; `Debugger::attach(pid, expected_base)` (compile-time cfg
  for Linux/Windows/macOS; the stub-platform arm errors with
  `attach by pid unsupported on this platform ...`) attaches instead;
  `Debugger::connect_gdb(addr, arch)` constructs
  `GdbStub::connect_arch`. The GDB form has `load_bias = 0`,
  `exe_path = "gdb://{addr}"` and `pid() == 0`.
- `load_bias`, `exe_path` and `exited` on the wrapper are mirrored from
  the native backend after each native call. `runtime_addr(static)` is
  `static.wrapping_add(load_bias)` for every backend.
- The common API is: `launch` / `attach` / `connect_gdb`, `continue_`,
  `step_into`, `step_over`, `step_out`, `note_call_return`, `threads` /
  `current_tid` / `select_thread`, `set_breakpoint`, `remove_breakpoint`,
  `toggle_breakpoint`, `breakpoints`, `set_breakpoint_with_condition`
  (optional condition string; `set_breakpoint` keeps its unconditional
  behaviour), `set_watchpoint` / `remove_watchpoint` / `watchpoints`,
  `registers`, `set_register`, `read_memory`, `write_memory`, `stack`,
  `unwind_frames`, `call_stack`, `call_stack_with`, `detach`, `pid`,
  `is_exited`.
  All return `DebugEvent::Stopped { reason }` or
  `DebugEvent::Exited(code)` where applicable. Shared pure helpers also
  public in this module: `BreakpointCondition` / `ConditionOp`
  (`parse` and `evaluate`), `CfaRule`, `unwind_stack_frames`,
  `call_stack_entries`, `dwarf_cfa_rule_at`, and `MAX_STACK_FRAMES`.
- Each native file defines its own identical copies of `Registers`
  (18 x86-64-shaped names: `rax rbx rcx rdx rsi rdi rbp rsp r8..r15 rip
  eflags`), `FrameInfo` and `DebugEvent`; `debugger.rs` re-exports the
  selected backend's types (`pub use imp::{DebugEvent, FrameInfo,
  Registers}`) plus `NativeDebugger = imp::Debugger`.
- On every GDB stop, `handle_gdb_stop` sets `exited` for `W`/`X` stop
  replies and otherwise refreshes the cached `last_regs` with a fresh
  `g` read, so the GUI/headless code always sees current registers.
  `gdb_regs_to_x86` maps the stub's register set onto the x86-shaped
  `Registers`; for AArch64 this is lossy best-effort (see the GDB
  section).

## Capabilities

✓ = implemented · ~ = partial/degenerate · ✗ = not implemented ·
† = implemented in code but unverified (macOS, see its section).

| Capability | Linux ptrace | Windows Debug API | macOS Mach † | GDB RSP (QEMU) | Stub |
|---|---|---|---|---|---|
| Launch new process | ✓ spawn under `PTRACE_TRACEME` | ✓ `CreateProcessW` + `DEBUG_ONLY_THIS_PROCESS` | ✓† spawn + `task_for_pid` | — (connect only) | ✗ |
| Attach to running process | ✓ `PTRACE_ATTACH` (leader only) | ✓ `DebugActiveProcess` | ✓† `task_for_pid` | ~ connect to stopped stub | ✗ |
| Software breakpoints | ✓ `int3` (0xCC) patch | ✓ `int3` (0xCC) patch | ✓† 0xCC / ARM64 `BRK #0` | ✓ `Z0`/`z0` | ✗ |
| Conditional breakpoints | ✓ client-side eval on hit | ✗ (condition rejected) | ✗† (condition rejected) | ✓ client-side eval on `Z0` hit | ✗ |
| Hardware watchpoints | ✓ DR0–DR3 (via wrapper) | ✗ | ✗ | ✗ via wrapper (client `Z2`–`Z4` exists) | ✗ |
| Threads | ✓ tracked, new tids auto-traced | ~ tracked (`select_thread` unsupported) | ~ main thread only | ~ `qfThreadInfo`/`Hg` | ✗ empty |
| Continue | ✓ | ✓ | ✓† | ✓ `c` | ✗ |
| Step into | ✓ `PTRACE_SINGLESTEP` | ✓ EFLAGS TF | ✓† x86_64 TF; ~ ARM64 (no TF, degenerates) | ✓ `s` | ✗ |
| Step over | ✓ temp BP after `call`, else step | ✓ same | ✓† x86_64 same; ~ ARM64 = step-into | ~ temp BP at resume address, else plain `s` | ✗ |
| Step out | ✓ temp BP at `[rsp]` | ✓ same | ✓† same | ~ temp BP at frame return address, else plain `s` | ✗ |
| Registers read | ✓ `PTRACE_GETREGS` | ✓ `GetThreadContext` | ✓† `thread_get_state` | ✓ `g` (cached after stop) | ✗ |
| Registers write | ✓ `PTRACE_SETREGS` | ✓ `SetThreadContext` | ✓† `thread_set_state` | ✓ `G` (whole blob) | ✗ |
| Memory read | ✓ `PTRACE_PEEKDATA` loop | ✓ `ReadProcessMemory` | ✓† `vm_read_overwrite` | ✓ `m`, chunked at 256 B | ✗ |
| Memory write (public API) | ✗ (wrapper errors) | ✗ (wrapper errors) | ✗ (wrapper errors) | ✓ `X` packets | ✗ |
| Stack dump (`stack(n)`) | ✓ qwords at RSP | ✓ qwords at RSP | ✓† qwords at SP | ✓ qwords at SP via `m` | empty |
| Stack unwind (`unwind_frames` / `call_stack_with`) | ✓ rbp-chain (cap 128) + CFA via wrapper | ✓ rbp-chain (cap 128) + CFA via wrapper | ✓† rbp/fp-chain (cap 128) + CFA via wrapper | ✓ rbp-chain via shared helper + CFA via wrapper | empty |

Notes applying to all native backends:

- The public `write_memory` exists on the wrapper: the gdbstub arm
  sends binary `X` packets (client `write_mem`), every native arm
  returns `write_memory unsupported by native backend yet`. Internally,
  each native backend writes only breakpoint bytes (save original,
  patch, restore on hit/remove; macOS additionally has a private
  `write_memory` for that patching).
- `stack(n)` is a raw qword dump from `rsp`/`sp`, not a backtrace.
- `unwind_frames` walks the frame-pointer chain from the current
  registers on every backend: frame 0 is the live `rip`/`rsp`/`rbp`;
  each next frame reads the saved rbp/fp at `[rbp]` and the return
  address at `[rbp + 8]` (next `rsp = rbp + 16`). It stops at
  `max_frames` (clamped to `MAX_STACK_FRAMES = 128`), a zero or
  non-increasing rbp, a zero return address, a failed read, or a
  repeated frame. The wrapper's `call_stack_with(max_frames, cfa_rule,
  symbol)` / `call_stack(max_frames)` (backed by the pure helpers
  `unwind_stack_frames` and `call_stack_entries`) returns
  `(runtime_pc, Option<symbol>)` pairs and first applies an optional
  CFA rule: `register + offset`, return address at `[cfa - 8]`, and
  for rbp/fp-relative rules the saved pointer at `[cfa - 16]`. The
  walk requires the CFA to advance past current `rsp` and rejects a
  repeated CFA; supported CFA base registers are `rbp`/`fp`/`x29` and
  `rsp`/`sp`. `dwarf_cfa_rule_at` converts `symbols::dwarf::cfa_rule_at`
  (the `.eh_frame`/`.debug_frame` CFA rule only — no CFI saved-register
  restore rules) for x86-64 databases; AArch64 and other registers
  fall back to the frame-pointer chain. `FrameInfo.func_addr` stays
  `None`; names come from the caller's `symbol` callback. The GUI and
  `--debug-run` supply database CFA rules and symbol names;
  `--debug-gdb` frames are address-only. See `docs/SEH_UNWINDING.md`
  for exception unwind metadata.
- Conditional breakpoints (`set_breakpoint_with_condition`, condition
  `reg==value` or `reg!=value`, `reg` in `Registers::NAMES` or the
  mapped aliases `pc`/`sp`/`fp`/`cpsr`/`x0`–`x15`/`x29`, value `0x`
  hex or decimal) are evaluated client-side at a hit with the hit
  registers (Linux backs `rip` up to the breakpoint address). A false
  condition continues without reporting a stop; the Linux backend
  single-steps over the restored instruction and resumes, the GDB
  backend sends `c` again (capped at 1000 consecutive auto-resumes).
  Windows/macOS native and stub backends reject non-empty conditions
  with an unsupported error.
- Temporary breakpoints (step-over/step-out) are stored in the same
  breakpoint map flagged `temporary` and are excluded from
  `breakpoints()`; they have no condition.

## Linux ptrace backend (`src/debuggers/debugger_linux.rs`)

Status line in the file header: `ESTABLISHED`. Scope per the header:
x86-64 ELF children only.

- Launch: `Command` with a `pre_exec` hook calling
  `ptrace(PTRACE_TRACEME)` (0) in the child, stdio attached to
  `/dev/null`, then a blocking `waitpid` for the exec stop. Load bias
  comes from the first matching mapping in `/proc/<pid>/maps` minus
  `expected_base & !0xfff` (0 on any failure).
- Attach: `PTRACE_ATTACH` (16) on the process's thread-group leader
  only — pre-existing threads of the target are not traced, but
  fork/clone tracing is armed like `launch`, so threads created after
  the attach are auto-traced. The initial `SIGSTOP` stop is consumed;
  `exe_path` comes from `/proc/<pid>/exe` and the load bias from its
  maps (`compute_attach_load_bias`). EPERM/EACCES is reported with a
  yama-scope hint.
- Threads: tracked tids with `threads()`/`current_tid()`/
  `select_thread()`; all waits are `waitpid(-1, __WALL)`, and new tids
  (from `PTRACE_GETEVENTMSG`) are auto-traced.
- Hardware watchpoints: DR0–DR3/DR7 via `set_watchpoint`/
  `remove_watchpoint`/`watchpoints` (kinds Exec/Read/Write/Access,
  lengths 1/2/4/8, Exec must be 1 byte and aligned): an Exec watchpoint
  stops before the instruction runs (single-stepped over with the slot
  disabled, then re-enabled), a data watchpoint stops after the
  accessing instruction. Installed watchpoints are cleared (DR7/DRn
  zeroed) on detach.
- Syscalls used (constants at the top of the file): `PTRACE_TRACEME` 0,
  `PTRACE_PEEKDATA` 2, `PTRACE_POKETEXT` 4, `PTRACE_CONT` 7,
  `PTRACE_SINGLESTEP` 9, `PTRACE_GETREGS` 12, `PTRACE_SETREGS` 13,
  `PTRACE_DETACH` 17. `PTRACE_PEEKTEXT` (1) is defined but unused;
  `peek_word` uses `PTRACE_PEEKDATA`. Raw `ptrace`/`waitpid`/`kill` are
  declared directly in an `unsafe extern "C"` block — no libc crate.
- Breakpoints: the byte at the target is read (first byte of the
  peeked word), overwritten with `0xCC` via `PTRACE_POKETEXT`. On a
  `SIGTRAP` stop with `rip - 1` naming a breakpoint, the original byte
  is restored, `rip` is reset to the breakpoint address, and the
  address is remembered as `hit_breakpoint`. The next resume first
  single-steps over the restored instruction and reinserts the byte
  (`step_over_hit_breakpoint`, guarded by `stepping_over` so the
  step-trap `SIGTRAP` is not mistaken for a fresh hit). A breakpoint
  condition is checked after restoring the byte and backing `rip` up;
  when false the backend single-steps over the instruction and resumes
  all threads without returning a stop.
- Step-over decodes the instruction at `rip` with
  `crate::isa::x86_64::decode`; only `InstrKind::Call` gets the
  temporary-breakpoint-after-the-call treatment, anything else falls
  back to `step_into`. Step-out places a temporary breakpoint at the
  return address read from `[rsp]`, falling back to `step_into` if
  that read is not 8 bytes.
- Registers: `PTRACE_GETREGS` into a 27-field x86-64
  `user_regs_struct`; writes do a read-modify-write so untouched
  fields (cs, ss, segment bases) survive. Only the 18 named registers
  are exposed.
- Memory: `read_memory` loops `peek_word` in 8-byte little-endian
  words. There is no memory-write API.
- Waits are blocking `waitpid` calls: the file header warns that the
  GUI buttons therefore freeze the window while the child runs, and
  short-lived debuggees are the intended scope.
- `detach()` sends `PTRACE_DETACH` (if not exited) and then kills and
  reaps the child — the child does not survive detach. `Drop` kills
  with `SIGKILL` and reaps if the child is still there.

## Windows Debug API backend (`src/debuggers/debugger_win.rs`)

This file exists and is a full backend, not a stub (1646 lines);
`debugger.rs` selects it under `#[cfg(target_os = "windows")]`.
Header scope: x86-64 PE children. It has no `Status:` line.

- Launch: `CreateProcessW` with `DEBUG_ONLY_THIS_PROCESS` (0x200) and
  a quoted command line built from `exe` + `args`, then waits for the
  initial breakpoint stop. Only the initial process is debugged:
  child processes are outside the debug scope of this flag.
- Attach: `DebugActiveProcess(pid)` (after `OpenProcess`), waiting
  for the same initial stop; load bias from the attach stream's
  `CREATE_PROCESS_DEBUG_EVENT` as in launch, existing threads join
  the thread map, kill-on-exit is cleared, and `Drop` releases an
  attached target via detach instead of terminating it.
- Threads: tracked via the thread-event handle map; `threads()`/
  `current_tid()` report them with the stopped thread auto-selected,
  but manual `select_thread` is unsupported (returns `false`).
- `OutputDebugString` payloads are decoded (UTF-16LE when unicode,
  capped at 64 KiB) into a buffer drained by `take_logs()`;
  `headless_session` prints them as `[debug] output: ...` lines.
- Event loop: `WaitForDebugEventEx` with `DWORD_INFINITE`. The loop
  handles `EXCEPTION_DEBUG_EVENT`, `CREATE_PROCESS_DEBUG_EVENT`,
  `CREATE_THREAD_DEBUG_EVENT`, `EXIT_THREAD_DEBUG_EVENT`,
  `EXIT_PROCESS_DEBUG_EVENT` and `LOAD_DLL_DEBUG_EVENT`, continuing
  the non-exception events immediately and keeping a handle map of
  threads (`OpenThread` with `THREAD_GET_CONTEXT | SET_CONTEXT |
  SUSPEND_RESUME | QUERY_INFORMATION`). A stop returned to the caller
  stays pending (`PendingStop`): the thread remains suspended for
  inspection and the next resume passes the stored status
  (`DBG_CONTINUE` 0x10002, or `DBG_EXCEPTION_NOT_HANDLED` 0x80010001
  for first-chance exceptions) to `ContinueDebugEvent`.
- Breakpoints/stepping mirror Linux: `int3` patching, byte restore +
  `rip` reset on hit, TF (EFLAGS bit 0x100) set via thread context for
  single-step and to step over a hit breakpoint, temporary
  breakpoints for step-over (x86-64 `call` decode, same as Linux) and
  step-out (`[rsp]`). A faulted stepped instruction consumes the
  backend's single-step state via `clear_trap_flag_if_ours`.
- Memory: `ReadProcessMemory` (short reads return what was readable);
  writes are breakpoint-only: `WriteProcessMemory` + 
  `FlushInstructionCache`, retrying under
  `VirtualProtectEx(PAGE_EXECUTE_READWRITE)` and restoring the old
  protection when the code page is not directly writable. The wrapper
  `write_memory` remains unsupported here, and `set_breakpoint_with_condition`
  rejects a condition with `conditional breakpoints unsupported by this
  platform's native backend` (an unconditional update is accepted).
- Registers: the AMD64 `CONTEXT` (1232 bytes) is accessed by hard-coded
  field offsets (`CONTEXT_FULL` 0x100007); writes read-modify-write so
  segments/debug/FP state survives.
- Load bias: from `CREATE_PROCESS_DEBUG_EVENT`'s `lpBaseOfImage`
  minus the PE optional-header `ImageBase` read from the file itself
  (`pe_image_base`, magic 0x20b/0x10b), falling back to
  `expected_base & !0xFFFF` (64K allocation granularity).
- `detach()` restores all inserted breakpoint bytes, calls
  `DebugSetProcessKillOnExit(0)`, continues any pending event and
  `DebugActiveProcessStop(pid)` — detach is intended to let the child
  live. `Drop` on a still-attached, unexited debugger instead calls
  `TerminateProcess(process, 1)`.
- Diagnostic noise: `launch` and `wait_event` unconditionally
  `eprintln!` `[dbgwin] ...` lines (creation result, every waited
  event code) to stderr.

## macOS Mach backend (`src/debuggers/debugger_macos.rs`) — unverified

> **Caveat, quoted from the file header:** "best effort, unverified on
> a Mac … written on a Linux host with no macOS target/toolchain
> available, so it has not been compiled or run … Expect to fix
> constants/signatures against the macOS SDK headers on first build."
> Status line: `BEST-EFFORT (uncompiled)`. Treat every macOS claim
> below as design intent in the code, not as tested behaviour. The
> `#[cfg(target_os = "macos")]` gate in `debugger.rs` keeps it out of
> Linux builds.

How it is supposed to work, per the header and code:

- Launch: spawn the child (stdio to `/dev/null`), `task_for_pid` for
  a task port, `task_suspend`, pick the "main" thread heuristically
  (the thread with the most CPU time in `thread_info` basic info),
  freeze every other thread with `thread_suspend` for the whole
  session, install an exception port
  (`task_set_exception_ports` with `EXC_MASK_BREAKPOINT`) drained by a
  receiver thread doing `mach_msg`, then leave every thread with
  exactly one outstanding suspend so launch returns stopped.
  Threads the child creates later are not tracked.
- Attach (`attach(pid, ...)`): `task_for_pid` on an existing process;
  the whole task is suspended and the main thread is left stopped
  mid-execution, non-main threads stay frozen for the session and are
  resumed by detach/drop, and the target itself is never killed there
  (no child is owned). Load bias reuses the same dyld walk.
- Breakpoint hits are delivered as Mach exceptions the kernel holds
  until replied to; the receiver deliberately does not ack, so
  register/memory reads happen while the thread is held. Resuming
  steps over the hit breakpoint first (x86_64: arm `rflags.TF`, ack,
  catch the step trap, reinsert, suspend-before-ack). This exception
  machinery exists because a suspend-and-poll loop would lose the
  synchronous trap to the default SIGTRAP handler.
- Breakpoint bytes: `0xCC` on x86_64, `BRK #0` (`00 00 20 D4`) on
  ARM64. Memory reads via `vm_read_overwrite`; breakpoint writes via
  `mach_vm_protect` READ|WRITE|COPY, `vm_write`, restore
  READ|EXECUTE, plus `sys_dcache_flush`/`sys_icache_invalidate` on
  ARM64 — the same protected-page problem as Windows text pages. The
  private `write_memory` is breakpoint-only; conditional breakpoints
  are rejected with the same unsupported error as Windows.
- Registers: `thread_get_state`/`thread_set_state` with
  `x86_THREAD_STATE64` (flavor 4) or `ARM_THREAD_STATE64` (flavor 6).
  On ARM64 the mapping into the x86-shaped `Registers` is the same
  lossy one as the GDB backend (`rax=x0 … rbp=x29/fp, rip=pc,
  eflags=cpsr`); `x16..x28` and `lr` are preserved across
  `set_register` read-modify-write but invisible through `Registers`.
  Any other architecture errors from `get_raw_state` with
  "unsupported macOS architecture … for the Mach debugger".
- Step-over on x86_64 decodes with the x86-64 decoder like Linux; on
  ARM64 there is no decode and step-over is just step-into. ARM64
  single-step itself is a no-op (no TF in Mach thread state;
  MDSCR_EL1.SS is not exposed), so stepping degenerates to running
  until the next trap or exit.
- Load bias: best-effort `TASK_DYLD_INFO` walk of
  `dyld_all_image_infos`, matched by basename; any failure falls back
  to bias 0 (non-PIE static addresses then still work, PIE ones will
  not). Exit is polled with `waitpid(WNOHANG)` on a 5 ms condvar
  timeout alongside the exception port.
- `detach()` restores breakpoint bytes, clears TF/acks any held
  exception, hands breakpoint exceptions back to the default handler
  (`MACH_PORT_NULL`), resumes/deallocates threads and ports — then
  kills and reaps the child, mirroring Linux ("the child does not
  survive detach"). `Drop` calls `detach` if a child is present.
- Risky areas the header itself lists to check first on a Mac:
  MIG reply-id (+100) and `msgh_bits` construction, `thread_suspend`
  on an exception-held thread, ARM64 thread-state flavor/count (the
  struct includes a pad word), `mach_vm_protect` set-maximum
  semantics on text pages, and the spawn-to-`task_suspend` race (the
  child runs briefly before being frozen).

## Stub backend (`src/debuggers/debugger_stub.rs`)

Selected for every `target_os` other than linux/windows/macos. It
implements the full native API surface so the dispatch compiles
unchanged, but every operation returns the same error:

```
debugger backend is only available on Linux (ptrace) in this build
```

(note the message is stale — Windows and macOS natives now exist;
the string is what the code actually returns; the wrapper's
stub-platform `attach` arm instead errors with `attach by pid
unsupported on this platform (no native attach backend)`).
Exceptions: `breakpoints()`, `stack()`, `unwind_frames()` and
`threads()` return empty, `current_tid()` is 0 (the pid fallback),
`select_thread()` is `false`, `detach()` is a no-op, `pid()` is 0,
`is_exited()` is `true`, and `headless_session` returns the error. The `Registers`/`get`/`set`
pure data plumbing works, but no backend operation ever produces a
live value. The GDB backend remains usable on stub platforms.

## GDB RSP backend (`src/debuggers/debugger_gdb.rs` + dispatch)

Status line: `ESTABLISHED`. A small portable RSP client for QEMU's
gdbstub (`qemu-x86_64 -g 1234`, `qemu-system … -s`/`-gdb tcp::1234`),
over a plain `TcpStream` (10 s read timeout, 5 s write timeout,
`TCP_NODELAY`). No platform APIs.

Framing: `$<payload>#<2-hex checksum>` with `+`/`-` acknowledgements
(a `-` causes one resend of the identical packet; replies are
checksum-verified and acked `+`/`-`). Receive handles `}` escapes
(next byte XOR 0x20), stray acks, a raw 0x03 byte as a synthetic
`S05`, and silently skips `O<hex>` console-output packets. The
`no_ack_mode` starts `false` from `connect`; the wrapper's
`connect_gdb` calls `enable_no_ack()` (best-effort, result ignored)
right after connecting. Stop replies are parsed by `parse_stop_reply`: `S`/`T`
plus two hex signal digits (`05` = SIGTRAP), and `W`/`X` for exit
(`W` carries a hex exit code; `X` does not, dispatched as 0).

Verbs actually sent (grep-verified exhaustive list for this file):

| Packet | Rust entry point | Purpose |
|---|---|---|
| `?` | `stop_reason` | initial stop reason |
| `g` | `read_register_bytes` / `read_regs` | read all registers (hex blob) |
| `G<hex>` | `write_register_bytes` / `write_regs` | write all registers (whole encoded blob) |
| `m<addr:x>,<len:x>` | `read_mem` | read memory, chunked to 256 bytes per packet |
| `X<addr:x>,<len:x>:<hex>` | `write_mem` | write memory (binary `X` packets) |
| `c` | `cont` | continue |
| `s` | `step` | single-step |
| `Z0,<addr:x>,<kind>` | `set_breakpoint` | insert software breakpoint; kind 1 = x86_64, 4 = aarch64 |
| `z0,<addr:x>,<kind>` | `remove_breakpoint` | remove software breakpoint |
| `Z2`/`Z3`/`Z4,<addr:x>,<len:x>` | `set_watchpoint` | insert hardware watchpoint (write/read/access; client-level — the wrapper reports watchpoints unsupported for GDB) |
| `z2`/`z3`/`z4` | `remove_watchpoint` | remove hardware watchpoint (length from the tracked set) |
| `qfThreadInfo`/`qsThreadInfo` | `list_threads` | list target thread ids |
| `Hg<tid:x>` / `Hc<tid:x>` | `set_thread` / `set_continue_thread` | select general-query / continue thread |
| `qSupported:vContSupported+`, `vCont?`, `vCont;c:<tid>` / `vCont;s:<tid>` | `vcont_supported`/`cont_tid`/`step_tid` | negotiate and use per-thread continue/step when the stub supports it (plain `Hg`+`c`/`s` fallback otherwise) |
| `D` | `detach` | detach from stub |

Register decoding: `X86_64Regs` (QEMU order rax…rip, then eflags;
accepts the trimmed 168-byte and full 216-byte reply layouts; encodes
24 qwords with zeroed segment registers) and `Aarch64Regs`
(x0–x30, sp, pc, cpsr). Arch names accepted by `GdbArch::parse`:
`x86_64|x86-64|amd64|x64` and `aarch64|arm64`; anything else is an
error unless `connect` (x86_64 default) is used directly.

Dispatch-level behaviour and limits (`src/debuggers/debugger.rs`):

- No launch and no load bias: `runtime_addr` is the identity, so
  breakpoint addresses are effectively guest addresses as given.
- `registers()`/`set_register()`/`stack()`/`unwind_frames()` work
  from the `last_regs` cache refreshed on each stop. Before the
  first stop they fail/empty with "no registers (target not stopped
  yet)". After a stop, `stack(n)` reads `n` qwords at the cached SP
  via `m`, returning empty on any read failure.
- `set_register` clones the cached set, applies one named register
  (x86 names, or `x0..x30`/`sp`/`pc`/`cpsr`/`lr`/`fp` on AArch64 —
  unknown names error), and rewrites the whole blob with `G`.
- `step_over` places a temporary breakpoint at the resume address
  (caller hint via `note_call_return`, keyed to the pc it was noted
  at, else a local decode of the call at pc) and continues there,
  falling back to a plain `s` single-step when no target can be
  determined. `step_out` does the same at the current frame's return
  address, also falling back to a plain step. (The dispatch builds
  these over `Z0`+`c`/`s`; the hint exists because the stub has no
  instruction-length information of its own beyond the local decode.)
- `threads()` queries `qfThreadInfo`/`qsThreadInfo`, cached until the
  next stop (dropped in `handle_gdb_stop`); a stub listing no threads
  reports the current `Hg` thread, or placeholder tid 0.
  `current_tid()` reports the `Hg`-selected thread (0 when none);
  `select_thread()` sends `Hg<tid>` and reports whether the stub
  accepted it.
- `unwind_frames` walks the frame-pointer chain from the cached
  pc/sp/(rbp|x29) using the shared helper and `m` reads (cap 128);
  `call_stack_with` can add CFA rules from a database. Before the
  first stop both fail/empty with "no registers (target not stopped
  yet)".
- `set_breakpoint_with_condition` stores the parsed condition in a
  client-side map keyed by breakpoint address (`Z0` itself stays
  unconditional). On a `SIGTRAP` stop (`signal == Some(5)`, no
  watchpoint) at a conditioned pc, the wrapper refreshes registers via
  `g`, evaluates the condition against the x86-shaped `Registers`
  mapping, and when false sends `c` again (`gdb_filter_stop`, capped
  at 1000 consecutive resumes). Removing or toggling the breakpoint
  removes its condition.
- `detach` sends `D`, ignores its error, and the wrapper marks the
  session exited (`exited.or(Some(0))`); what the stub/target does
  afterwards is the stub's business.
- Not implemented in this client: single-register `p`/`P` packets and
  continue/step-with-signal (`C`/`S`). Wrapper-level watchpoints are
  unsupported for GDB (`watchpoints unsupported by the gdb backend`)
  even though the client implements `Z2`–`Z4` above.

## Platform requirements

### Linux — ptrace scope

Launch traces its own freshly spawned child (`PTRACE_TRACEME` in
`pre_exec`); `attach()` uses `PTRACE_ATTACH` on the thread-group
leader only (pre-existing threads of the target are not traced;
threads created after the attach are auto-traced).
With the Yama LSM, `kernel.yama.ptrace_scope=1` (the common default)
permits a parent to trace its descendants, so launch works
unprivileged, while attach to a non-descendant needs scope 0, the
same user, or root; `ptrace_scope=2` restricts ptrace to
`CAP_SYS_PTRACE`/admin processes and `=3` denies ptrace entirely; in
both cases launch/attach fails and the OS error is surfaced by the
backend (attach maps EPERM/EACCES to a yama hint). Debugging setuid
helpers remains out of scope under the usual ptrace restrictions.
The child must be an x86-64 ELF (the `GETREGS` layout and the
step-over decoder are x86-64), and `/proc/<pid>/maps` must be readable
for the load bias (failure falls back to bias 0). Launch-child stdio
is `/dev/null` and the waits are blocking.

### Windows — Debug API

Only built on `target_os = "windows"`, x86-64 PE children. Launch
creates the child itself with `DEBUG_ONLY_THIS_PROCESS`, so
same-user, own-child debugging is the supported shape; `attach()`
additionally uses `DebugActiveProcess` (same user/integrity level or
elevation as the target). It never raises `SeDebugPrivilege`, and
cannot debug protected/elevated/other-user processes or child
processes of the debuggee — OS errors from `CreateProcessW` /
`OpenProcess` are reported via `GetLastError` strings. Code pages
are made writable on demand for breakpoint patching
(`VirtualProtectEx`), so targets that refuse writes to their text
pages will fail breakpoint insertion silently in the temp-breakpoint
paths and with a reported error where the byte must be read first.
The GUI is a `windows_subsystem` binary (`src/main.rs`), and the
backend's unconditional `[dbgwin]` stderr diagnostics are worth
knowing about when capturing headless output.

### macOS — SIP, entitlements, unverified Mach backend

The common failure is `task_for_pid`: getting a Mach task port for
another process requires root, or a debugger entitlement on the
*debugger* binary — `com.apple.security.cs.debugger` /
`get-task-allow`, e.g. via `codesign -s - --entitlements <plist>
<binary>` (this advice is in the `launch` error string itself). A
plain unsigned `cargo` build will normally fail there. SIP
additionally blocks task ports for system/Apple binaries regardless
of entitlements, and hardened-runtime/library-validation targets may
refuse the `vm_write` patching breakpoints need. Only the
heuristically-picked main thread is debugged; other threads stay
frozen and later threads are untracked. All of this is on top of the
backend being uncompiled/unverified (see its section): expect SDK
header fixes before it runs at all.

### Cross-cutting

- Aarch64 native debugging exists only via the GDB backend (typical
  QEMU guest) and the unverified macOS mapping; Linux/Windows
  natives are x86-64 only.
- No child-process debugging on any backend (Linux traces one thread
  group — its `waitpid(-1, __WALL)` waits cover any traced thread;
  macOS `task_for_pid` is single-task; Windows uses
  `DEBUG_ONLY_THIS_PROCESS`).
- Debuggee arguments: the API takes `args`, but every in-tree caller
  (GUI launch, both headless sessions) passes `&[]`, and stdio is
  `/dev/null` on the spawn-based natives. There is no way from the
  CLI or GUI to pass arguments or interact with the debuggee's
  terminal.
- All execution waits are synchronous: GUI button handlers call the
  backend inline, so the window freezes until the next stop/exit
  (explicitly documented for Linux; the same shape everywhere, with
  the GDB client bounded by its 10 s read timeout).

## CLI modes (`src/main.rs`)

Both modes are dispatched by exact-token search before the GUI
fall-through, print their transcript to stdout, exit 0 on success,
2 on usage/argument errors and 3 on session failure, and take the
token immediately after the mode flag as the positional.

### `--debug-run FILE [--breakpoint SPEC]...`

```
decompilation-craft --debug-run FILE [--breakpoint main|0xADDR]...
```

`run_debug` loads `FILE` as a database (for symbol resolution and
`expected_base` = minimum segment address, or 0) and also passes it
as the executable path, which is why `-` is rejected up front with
`--debug-run needs a real executable path` (exit 2). Each
`--breakpoint` spec resolves in order: `parse_hex` (0x-prefixed hex,
decimal, or bare hex), then a function name via
`db.function_by_name`, then the literal `entry` if nonzero; anything
else is `unknown breakpoint {spec}` (exit 2). With no `--breakpoint`
at all, one default is synthesized: function `main`, else `entry`.

It calls `debugger::headless_session`, i.e. the selected native
backend's headless session (Linux on Linux, Windows on Windows,
macOS on macOS, error on stub platforms). The transcript is:
`[debug] launched pid … bias …`, one `[debug] breakpoint at …` line
per breakpoint (static and runtime addresses), `[debug] continue ->
…`, register lines `[reg] name = 0x…` for all 18 names, an 8-qword
`[stack]` dump, a `[frames]` header with one
`[frame] #<n> 0x<runtime_pc>` line per stack frame (plus a trailing
function name when known; the session loads `FILE` with `formats::load`
best-effort for names and x86-64 CFA rules, so a corrupt/unparseable
file degrades to address-only frame-pointer frames),
`[debug] step into -> …`, then repeated continues until
`[debug] exited <code>` (giving up with a stop-limit line after 1000
stops). There is no `--arch` here and no way to pass debuggee
arguments; breakpoint conditions are not exposed on `--debug-run`
(API/GUI only).

### `--debug-gdb HOST:PORT [--arch ID] [--breakpoint SPEC]... [--file DB]`

```
decompilation-craft --debug-gdb HOST:PORT [--arch x86_64|aarch64]
                      [--breakpoint 0xADDR]...
```

`run_debug_gdb` connects to a stub at `HOST:PORT`; omitting it prints
`--debug-gdb needs HOST:PORT` plus usage (exit 2). `--arch` defaults
to `x86_64` and is validated by `GdbArch::parse` inside
`connect_arch`. `--breakpoint` resolution matches `--debug-run`
(hex, then symbol, then `entry`) but differs in two ways: there is
**no default breakpoint**, and symbol specs need `--file DB` to load
a database for name resolution (`symbol breakpoint '{spec}' needs
--file <binary>`, exit 2). `--file` is implemented but omitted from
the `USAGE` synopsis, and loading is best-effort (`.ok()`): a bad
`--file` silently degrades to no database rather than exiting 3.

It calls `debugger::headless_gdb_session` (`src/debuggers/debugger.rs`), which:
connects, queries the initial stop reason (`?`, because QEMU starts
already stopped and breakpoints must be set while stopped), sets
each breakpoint (`Z0`, addresses taken as given — the GDB backend
has load bias 0), continues (`c`), dumps registers (`rip/rsp/rbp/rax`
summary plus a `[reg]` line per available name from the cached
`g` read), dumps 8 stack qwords (`m`), prints `[frames]` /
`[frame] #<n> 0x<pc>` lines from `call_stack(32)` (addresses only —
no database is passed to the headless GDB session, so no symbols or
CFA rules), steps once (`s`), and continues once more. Progress also
goes to stderr as `[gdb] …` lines; failures print `[gdb] {e}` and
exit 3. A stub that stops answering errors out after the 10 s read
timeout instead of hanging. `--breakpoint` has no condition syntax.

Examples:

```sh
# Native (Linux shown; same flags dispatch to the platform backend)
qemu-system-x86_64 -gdb tcp::1234 -S -kernel image &   # stub, stopped
decompilation-craft --debug-gdb 127.0.0.1:1234 --arch x86_64 \
    --file ./image --breakpoint main
decompilation-craft --debug-run ./prog --breakpoint main
```

## GUI usage (`src/gui/app.rs`)

The GUI holds one `Option<Debugger>` plus a set of static-address
breakpoints (`BTreeSet<u64>`, saved/restored with projects). All
controls funnel into the same `debug_continue` / `debug_step_into` /
`debug_step_over` / `debug_step_out` / `toggle_breakpoint_at`
handlers, so behaviour differences between backends (e.g. GDB
step-out erroring) surface as `[debug] … failed: {e}` log lines.

Entry points:

- **Debugger menu**: `Launch (open ELF first)`, `Connect QEMU
  (gdbstub)...`, `Attach by PID...`, `Continue`, `Step into`,
  `Step over`, `Step out` (the run/step items enabled only while a
  debugger is attached), and `Detach`.
- **Toolbar**: `Run` launches if nothing is attached and continues
  otherwise (hover text still says "Launch/continue under ptrace" —
  stale wording on Windows/macOS/GDB), `QEMU` opens the connect
  dialog, and `Step into`/`Step over`/`Step out` buttons enabled
  only while attached and not exited.
- **Debugger pane** (right dock, "Data Type Manager + Debugger" →
  `Debugger` collapsing header, open by default): `state:` label,
  `Run/Continue` and step buttons (same handlers), editable
  **Registers**, **Stack (RSP)**, **Call stack**, **Edit memory...**
  button, **Breakpoints (static)** list with per-breakpoint condition
  inputs, and **Watchpoints** controls. There is still no live
  variables/locals view in the pane; the right dock's **Debug locals**
  panel shows static DWARF/PDB locals of the selected function.

Launching (`launch_debugger`) requires a real file behind the
database — the demo database logs `[debug] open a real ELF file
first (the demo database has no process)`. It detaches any current
session, computes `expected_base` from the minimum segment address,
launches with no arguments, applies all current breakpoints at
their bias-adjusted runtime addresses, and reports status
`launched (exec stop)`. Connecting (`connect_gdb`) does the same
over `Debugger::connect_gdb` with status `connected <host:port>`;
the `Connect QEMU (gdbstub)` dialog defaults to `127.0.0.1:1234`
and the database's arch, and its "Launch QEMU command" field is
display-only — the typed text is discarded, QEMU is run manually
(the dialog shows the `qemu-system-x86_64 -gdb tcp::1234 -S -kernel
...` example). Attaching (`attach_debugger`) computes `expected_base`
the same way, calls `Debugger::attach`, applies all current
breakpoints, and reports status `attached pid <pid>` (the
`Attach by PID` dialog's helper text still says "Linux ptrace
backend; the process must be attached by the same user or root").

Breakpoints in the GUI are static addresses. Toggle them with **F2**
at the selected disassembly address, by clicking the red gutter
(`●`, hover "toggle breakpoint") in the Listing view, or remove
them with the `x` buttons in the pane list. Toggling also updates a
live debuggee immediately (`toggle_breakpoint` at the runtime
address). Each pane row has a `cond` text field for the optional
`reg==value` / `reg!=value` condition; on focus loss a valid
condition is stored in `bp_conditions` (session-only, not saved in
`.dcproj`), applied to an attached debuggee with
`set_breakpoint_with_condition`, and invalid syntax logs
`[debug] bad breakpoint condition ...` without changing the stored
condition. Launch/connect/attach apply the saved conditions through
the same API; Windows/macOS backends report the condition as
unsupported.

**Watchpoints** in the pane (`Watchpoints (<n>)`): an address field
(prefilled from the selected listing address when empty), a
Write/Read/Access/Exec selector, a 1/2/4/8 B length selector (Exec
forces 1 B), and a `Set` button enabled only while a debugger is
attached; installed slots list as `slot <n> 0x<ADDR> <kind> <len>B`
(static address, bias-adjusted back) with an `x` button to remove.
`Set` calls the wrapper `set_watchpoint` at the runtime address —
on non-Linux backends/gdbstub that errors to the log/status.

On every stop (`handle_debug_event`), the listing/pseudocode
selection moves to the stopped RIP translated by the load bias
(`static_rip = rip - load_bias`), switching the displayed function
and re-decompiling if the function changed, and the register/stack
state is refreshed (`stack(16)`). `refresh_debugger_state` also calls
`call_stack_with(64, ...)` with `dwarf_cfa_rule_at(db, pc, bias)` as
the CFA rule source and function names from the database (with
session renames) as the symbol resolver. **Registers** shows one
editable hex text field per name in `Registers::NAMES`; leaving the
field (focus loss) parses the value and calls `set_register`, logging
`[debug] <name> = 0x<VAL>`. **Stack (RSP)** lists 16 qwords; clicking
a row jumps to the *value* address. **Call stack** lists
`#<index> 0x<static_pc> <name or ->` frames; clicking a frame jumps
to its static address. **Edit memory...** (enabled while a debugger
is attached) opens a dialog with a static address field (prefilled
from the selected listing address, converted with `runtime_addr`) and
a hex-bytes field (`90 cc 0x00` or contiguous; validated by
`parse_hex_bytes`), calls `Debugger::write_memory` and logs
`[debug] wrote N byte(s) at 0x...` or shows/logs the error in the
dialog. The pane shows `not launched` before any session and clears
registers/stack/frames on detach or exit.

GUI limitations worth knowing: memory write works only on the gdbstub
backend (the native arm returns `write_memory unsupported by native
backend yet`, shown in the dialog as an error), conditional
breakpoints work on Linux ptrace and gdbstub but Windows/macOS report
unsupported, there is no live locals view (only the static
DWARF/PDB **Debug locals** panel), and every control blocks until the
backend reports the next stop (see "Cross-cutting").

## Verification map

Claims above trace to these grep anchors: the `cfg` gates and
`Backend` dispatch in `src/debuggers/debugger.rs` (lines 9-20, `connect_gdb`,
`handle_gdb_stop`, `gdb_regs_to_x86`, `headless_gdb_session`); the
`pub fn launch/attach/threads/continue_/step_*/set_breakpoint/
registers/read_memory/stack/unwind_frames/detach/headless_session`
surface present in all four native files (linux/win/macos/stub;
watchpoint fns are Linux-native plus the wrapper in `debugger.rs`); ptrace
constants and `0xcc` patching in `debuggers/debugger_linux.rs`;
`CreateProcessW`/`WaitForDebugEventEx`/`WriteProcessMemory`/
`VirtualProtectEx` in `debuggers/debugger_win.rs`; `task_for_pid`/
`task_set_exception_ports`/`vm_write` and the
`BEST-EFFORT (uncompiled)` header in `debuggers/debugger_macos.rs`;
`Status: ESTABLISHED` in `debuggers/debugger_linux.rs` and `debuggers/debugger_gdb.rs`;
the RSP verbs `? g G m X c s Z0 z0 Z2-Z4 z2-z4 qfThreadInfo Hg
qSupported/vCont D` in `debuggers/debugger_gdb.rs`; and
`run_debug`/`run_debug_gdb` plus the `USAGE` synopses in
`src/main.rs`; shared unwind/condition helpers in
`src/debuggers/debugger.rs` (`BreakpointCondition`, `unwind_stack_frames`,
`call_stack_entries`, `dwarf_cfa_rule_at`, `MAX_STACK_FRAMES`); call
stack/condition/memory-edit GUI wiring in `src/gui/app.rs`
(`dbg_frames`, `bp_conditions`, `Dialog::EditMemory`, `parse_hex_bytes`);
and pure unit tests in `tests/debugger_unit_lib.rs`. `docs/USER_GUIDE.md`
§9-10 and `docs/CLI_REFERENCE.md` describe the same GUI/CLI surface
from the user side.
