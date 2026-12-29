//! Debugger backend selection.
//!
//! The native backend is ptrace on Linux, the Win32 Debug API on
//! Windows, Mach on macOS (best effort, unverified on a Mac - see
//! `debugger_macos.rs`) and a stub elsewhere. A portable GDB remote
//! serial protocol backend is also available for connecting to QEMU's
//! gdbstub (`target remote :1234`).

#[cfg(target_os = "linux")]
#[path = "debugger_linux.rs"]
mod imp;
#[cfg(target_os = "windows")]
#[path = "debugger_win.rs"]
mod imp;
#[cfg(target_os = "macos")]
#[path = "debugger_macos.rs"]
mod imp;
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
#[path = "debugger_stub.rs"]
mod imp;

pub use imp::{DebugEvent, FrameInfo, Registers};

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Hard cap for every stack walk, including callers requesting more
/// frames than this. Corrupt chains and synthetic stacks cannot make
/// the unwind allocate without bound.
pub const MAX_STACK_FRAMES: usize = 128;

/// Comparison operator of a conditional breakpoint expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionOp {
    Eq,
    Ne,
}

/// Minimal conditional-breakpoint expression: `reg==value` or
/// `reg!=value`, where `reg` is one of [`Registers::NAMES`] and
/// `value` is a `0x`-prefixed hex or decimal integer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakpointCondition {
    pub register: String,
    pub op: ConditionOp,
    pub value: u64,
}

impl BreakpointCondition {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (lhs, op, rhs) = if let Some((lhs, rhs)) = text.split_once("==") {
            (lhs, ConditionOp::Eq, rhs)
        } else if let Some((lhs, rhs)) = text.split_once("!=") {
            (lhs, ConditionOp::Ne, rhs)
        } else {
            return Err(format!("expected reg==value or reg!=value, got '{text}'"));
        };
        let raw_register = lhs.trim().trim_start_matches('$').to_ascii_lowercase();
        if raw_register.is_empty() {
            return Err("missing register name in breakpoint condition".to_string());
        }
        let register = match raw_register.as_str() {
            "x0" => "rax",
            "x1" => "rbx",
            "x2" => "rcx",
            "x3" => "rdx",
            "x4" => "rsi",
            "x5" => "rdi",
            "x8" => "r8",
            "x9" => "r9",
            "x10" => "r10",
            "x11" => "r11",
            "x12" => "r12",
            "x13" => "r13",
            "x14" => "r14",
            "x15" => "r15",
            "x29" | "fp" => "rbp",
            "sp" => "rsp",
            "pc" => "rip",
            "cpsr" => "eflags",
            other => other,
        }
        .to_string();
        if !Registers::NAMES.contains(&register.as_str()) {
            return Err(format!(
                "unknown register '{register}' in breakpoint condition (use {})",
                Registers::NAMES.join(", ")
            ));
        }
        let rhs = rhs.trim();
        let value = if let Some(hex) = rhs.strip_prefix("0x").or_else(|| rhs.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
                .map_err(|_| format!("bad hex value '{rhs}' in breakpoint condition"))?
        } else {
            rhs.parse::<u64>()
                .map_err(|_| format!("bad integer value '{rhs}' in breakpoint condition"))?
        };
        Ok(Self {
            register,
            op,
            value,
        })
    }

    pub fn evaluate(&self, regs: &Registers) -> bool {
        let Some(actual) = regs.get(&self.register) else {
            return false;
        };
        match self.op {
            ConditionOp::Eq => actual == self.value,
            ConditionOp::Ne => actual != self.value,
        }
    }
}

/// CFA rule for one frame: the canonical frame address is
/// `register + offset`, with the caller's return address at
/// `[cfa - 8]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfaRule {
    pub register: String,
    pub offset: i64,
}

impl CfaRule {
    pub fn new(register: impl Into<String>, offset: i64) -> Self {
        Self {
            register: register.into(),
            offset,
        }
    }
}

/// Native ptrace/stub backend re-exported for direct access when needed.
pub type NativeDebugger = imp::Debugger;

enum Backend {
    Native(imp::Debugger),
    Gdb(GdbState),
}

struct GdbState {
    stub: super::debugger_gdb::GdbStub,
    last_regs: Option<super::debugger_gdb::GdbRegs>,
    breakpoints: BTreeSet<u64>,
    /// Conditional breakpoints evaluated client-side on stop (`Z0` is
    /// unconditional; a false condition resumes automatically).
    conditions: BTreeMap<u64, BreakpointCondition>,
    /// Cached thread list from the stub (`qfThreadInfo`); `None`
    /// means stale, so the next `threads()` call re-queries.
    /// Cleared on every stop, when threads may have changed.
    threads_cache: Option<Vec<u64>>,
    /// Step-over resume address noted by the caller:
    /// `(pc the hint was noted at, address after the call)`. The pc is
    /// `None` when registers were unknown at note time.
    step_over_target: Option<(Option<u64>, u64)>,
}

pub struct Debugger {
    inner: Backend,
    pub load_bias: u64,
    pub exe_path: String,
    pub exited: Option<i32>,
}

/// Hardware watchpoint trigger kind, backend-independent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchKind {
    Write,
    Read,
    /// Read or write (x86 DR7 R/W = 11; the GDB `Z4` access type).
    Access,
    Exec,
}

/// One installed hardware watchpoint, as reported by
/// [`Debugger::watchpoints`]: `slot` is the backend slot (DR0-DR3
/// on the native backend), `addr` a runtime address, `len` in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watchpoint {
    pub slot: usize,
    pub addr: u64,
    pub kind: WatchKind,
    pub len: u64,
}

impl Debugger {
    /// Spawn `exe` under the native ptrace backend.
    pub fn launch(exe: &Path, args: &[String], expected_base: u64) -> Result<Self, String> {
        let native = imp::Debugger::launch(exe, args, expected_base)?;
        Ok(Self {
            load_bias: native.load_bias,
            exe_path: native.exe_path.clone(),
            exited: native.exited,
            inner: Backend::Native(native),
        })
    }

    /// Attach to the running process `pid` under the native backend
    /// (Linux ptrace `PTRACE_ATTACH`). `expected_base` is as for
    /// `launch`. Supported by the Linux, Windows and macOS native
    /// backends; other platforms report unsupported.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    pub fn attach(pid: i32, expected_base: u64) -> Result<Self, String> {
        let native = imp::Debugger::attach(pid, expected_base)?;
        Ok(Self {
            load_bias: native.load_bias,
            exe_path: native.exe_path.clone(),
            exited: native.exited,
            inner: Backend::Native(native),
        })
    }

    /// Attach by pid needs a native backend with attach support;
    /// see the arm above.
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    pub fn attach(_pid: i32, _expected_base: u64) -> Result<Self, String> {
        Err("attach by pid unsupported on this platform (no native attach backend)".to_string())
    }

    /// Connect to a QEMU gdbstub (e.g. `127.0.0.1:1234`).
    pub fn connect_gdb(addr: &str, arch: &str) -> Result<Self, String> {
        let mut stub = super::debugger_gdb::GdbStub::connect_arch(addr, arch)?;
        let _ = stub.enable_no_ack();
        Ok(Self {
            inner: Backend::Gdb(GdbState {
                stub,
                last_regs: None,
                breakpoints: BTreeSet::new(),
                conditions: BTreeMap::new(),
                threads_cache: None,
                step_over_target: None,
            }),
            load_bias: 0,
            exe_path: format!("gdb://{addr}"),
            exited: None,
        })
    }

    pub fn runtime_addr(&self, static_addr: u64) -> u64 {
        static_addr.wrapping_add(self.load_bias)
    }

    pub fn pid(&self) -> i32 {
        match &self.inner {
            Backend::Native(n) => n.pid(),
            Backend::Gdb(_) => 0,
        }
    }

    /// Known thread ids of the debuggee. The GDB backend queries
    /// the stub (`qfThreadInfo`/`qsThreadInfo`) but caches the
    /// result: `refresh_debugger_state` calls this on every UI
    /// poll, and a packet roundtrip per poll is too heavy. The
    /// cache is dropped in `handle_gdb_stop`, so it is re-queried
    /// at most once per stop. A stub that lists no threads (or
    /// errors, cached as empty until the next stop) reports the
    /// current `Hg` thread, or the placeholder tid 0 when none
    /// was selected.
    pub fn threads(&mut self) -> Vec<i32> {
        match &mut self.inner {
            Backend::Native(n) => n.threads(),
            Backend::Gdb(g) => {
                if g.threads_cache.is_none() {
                    g.threads_cache = Some(g.stub.list_threads().unwrap_or_default());
                }
                let cache = g.threads_cache.as_ref().expect("just refreshed");
                if cache.is_empty() {
                    vec![g.stub.current_tid().map(|t| t as i32).unwrap_or(0)]
                } else {
                    cache.iter().map(|t| *t as i32).collect()
                }
            }
        }
    }

    /// Tid register/memory operations currently act on. The GDB
    /// backend reports the thread last selected with `Hg`, or 0
    /// when none was selected (basic stop replies carry no tid).
    pub fn current_tid(&self) -> i32 {
        match &self.inner {
            Backend::Native(n) => n.current_tid(),
            Backend::Gdb(g) => g.stub.current_tid().map(|t| t as i32).unwrap_or(0),
        }
    }

    /// Select a stopped thread as the current tid (native backend
    /// only; see its semantics). The GDB backend sends `Hg<tid>`
    /// and reports whether the stub accepted it (`OK`).
    pub fn select_thread(&mut self, tid: i32) -> bool {
        match &mut self.inner {
            Backend::Native(n) => n.select_thread(tid),
            // `as u32 as u64` keeps the bit pattern of the i32 ids
            // `threads()` produced from the stub's u64 tids.
            Backend::Gdb(g) => g.stub.set_thread(tid as u32 as u64).is_ok(),
        }
    }

    pub fn is_exited(&self) -> bool {
        self.exited.is_some()
    }

    fn sync_native(&mut self) {
        if let Backend::Native(n) = &self.inner {
            self.load_bias = n.load_bias;
            self.exe_path = n.exe_path.clone();
            self.exited = n.exited;
        }
    }

    fn handle_gdb_stop(&mut self, stop: super::debugger_gdb::StopReply) -> DebugEvent {
        // Threads may have exited or appeared while running; drop
        // the cached list so the next `threads()` re-queries.
        if let Backend::Gdb(g) = &mut self.inner {
            g.threads_cache = None;
        }
        if stop.is_exit() {
            let code = stop.exit_code().unwrap_or(0);
            self.exited = Some(code);
            return DebugEvent::Exited(code);
        }
        // Refresh registers so rip/sp are current after stop.
        if let Backend::Gdb(g) = &mut self.inner {
            if let Ok(regs) = g.stub.read_regs() {
                g.last_regs = Some(regs);
            }
        }
        DebugEvent::Stopped {
            reason: stop.description(),
        }
    }

    /// Process a GDB stop, automatically resuming when it is a
    /// software-breakpoint trap at a breakpoint whose condition
    /// evaluates false.
    fn gdb_filter_stop(
        &mut self,
        stop: super::debugger_gdb::StopReply,
    ) -> Result<DebugEvent, String> {
        const MAX_CONDITIONAL_RESUMES: usize = 1000;
        let mut stop = stop;
        for _ in 0..MAX_CONDITIONAL_RESUMES {
            let is_breakpoint_stop =
                !stop.is_exit() && stop.signal == Some(5) && stop.watchpoint.is_none();
            let ev = self.handle_gdb_stop(stop);
            if is_breakpoint_stop && self.gdb_condition_false_at_pc() {
                let next = match &mut self.inner {
                    Backend::Gdb(g) => g.stub.cont()?,
                    Backend::Native(_) => return Ok(ev),
                };
                stop = next;
                continue;
            }
            return Ok(ev);
        }
        Err("conditional breakpoint auto-continue limit reached".to_string())
    }

    fn gdb_condition_false_at_pc(&self) -> bool {
        let Backend::Gdb(g) = &self.inner else {
            return false;
        };
        if g.conditions.is_empty() {
            return false;
        }
        let Some(regs) = g.last_regs.as_ref() else {
            return false;
        };
        let Some(cond) = g.conditions.get(&regs.pc()) else {
            return false;
        };
        let Ok(regs) = gdb_regs_to_x86(regs) else {
            return false;
        };
        !cond.evaluate(&regs)
    }

    pub fn continue_(&mut self) -> Result<DebugEvent, String> {
        if matches!(&self.inner, Backend::Gdb(_)) {
            let stop = match &mut self.inner {
                Backend::Gdb(g) => g.stub.cont()?,
                Backend::Native(_) => unreachable!(),
            };
            return self.gdb_filter_stop(stop);
        }
        let Backend::Native(n) = &mut self.inner else {
            unreachable!();
        };
        let ev = n.continue_()?;
        self.load_bias = n.load_bias;
        self.exe_path = n.exe_path.clone();
        self.exited = n.exited;
        Ok(ev)
    }

    pub fn step_into(&mut self) -> Result<DebugEvent, String> {
        if matches!(&self.inner, Backend::Gdb(_)) {
            let stop = match &mut self.inner {
                Backend::Gdb(g) => g.stub.step()?,
                Backend::Native(_) => unreachable!(),
            };
            return self.gdb_filter_stop(stop);
        }
        let Backend::Native(n) = &mut self.inner else {
            unreachable!();
        };
        let ev = n.step_into()?;
        self.load_bias = n.load_bias;
        self.exe_path = n.exe_path.clone();
        self.exited = n.exited;
        Ok(ev)
    }

    pub fn step_over(&mut self) -> Result<DebugEvent, String> {
        if matches!(&self.inner, Backend::Gdb(_)) {
            let stop = match &mut self.inner {
                Backend::Gdb(g) => {
                    // The stub only single-steps (`s`), so stepping over a
                    // call is a temporary breakpoint at the resume address
                    // plus `c`. The address comes from the caller's hint
                    // when it was noted for this pc, else from decoding the
                    // instruction at pc; anything else is a plain step.
                    let hint = g.step_over_target.take();
                    let regs = gdb_refresh_regs(g);
                    let mut target = None;
                    if let Some((hint_pc, ret)) = hint {
                        let pc_matches = match (hint_pc, regs.as_ref()) {
                            (Some(hp), Some(r)) => hp == r.pc(),
                            _ => true,
                        };
                        let pc_differs = regs.as_ref().map_or(true, |r| ret != r.pc());
                        if pc_matches && pc_differs && ret != 0 {
                            target = Some(ret);
                        }
                    }
                    if target.is_none() {
                        if let Some(r) = regs.as_ref() {
                            target = gdb_call_return(g, r);
                        }
                    }
                    match target {
                        Some(t) => gdb_continue_to(g, t)?,
                        None => g.stub.step()?,
                    }
                }
                Backend::Native(_) => unreachable!(),
            };
            return self.gdb_filter_stop(stop);
        }
        let Backend::Native(n) = &mut self.inner else {
            unreachable!();
        };
        let ev = n.step_over()?;
        self.load_bias = n.load_bias;
        self.exe_path = n.exe_path.clone();
        self.exited = n.exited;
        Ok(ev)
    }

    pub fn step_out(&mut self) -> Result<DebugEvent, String> {
        if matches!(&self.inner, Backend::Gdb(_)) {
            let stop = match &mut self.inner {
                Backend::Gdb(g) => {
                    // Same temporary-breakpoint shape as step-over, with the
                    // resume address taken from the current frame (see
                    // `gdb_step_out_target`); no frame, plain step.
                    let regs = gdb_refresh_regs(g);
                    let pc = regs.as_ref().map(|r| r.pc());
                    let target = regs
                        .as_ref()
                        .and_then(|r| gdb_step_out_target(g, r))
                        .filter(|t| *t != 0 && pc.map_or(true, |p| *t != p));
                    match target {
                        Some(t) => gdb_continue_to(g, t)?,
                        None => g.stub.step()?,
                    }
                }
                Backend::Native(_) => unreachable!(),
            };
            return self.gdb_filter_stop(stop);
        }
        let Backend::Native(n) = &mut self.inner else {
            unreachable!();
        };
        let ev = n.step_out()?;
        self.load_bias = n.load_bias;
        self.exe_path = n.exe_path.clone();
        self.exited = n.exited;
        Ok(ev)
    }

    /// Note the runtime address execution should resume at when the
    /// call at the current pc is stepped over (`None` clears the hint).
    ///
    /// The gdbstub backend has no instruction-length information of
    /// its own beyond the local decode in `gdb_call_return`, and a
    /// caller driving it from a loaded database knows the exact next
    /// instruction, so it can supply encodings the decoder does not
    /// cover. The hint is keyed to the pc at note time and only used
    /// while stopped there. The native backend decodes the call
    /// itself and ignores the hint.
    pub fn note_call_return(&mut self, return_addr: Option<u64>) {
        if let Backend::Gdb(g) = &mut self.inner {
            g.step_over_target = return_addr.map(|ret| (g.last_regs.as_ref().map(|r| r.pc()), ret));
        }
    }

    pub fn set_breakpoint(&mut self, runtime_addr: u64) -> Result<(), String> {
        match &mut self.inner {
            Backend::Native(n) => {
                let r = n.set_breakpoint(runtime_addr);
                self.load_bias = n.load_bias;
                self.exe_path = n.exe_path.clone();
                self.exited = n.exited;
                r
            }
            Backend::Gdb(g) => {
                if !g.breakpoints.contains(&runtime_addr) {
                    g.stub.set_breakpoint(runtime_addr)?;
                    g.breakpoints.insert(runtime_addr);
                }
                Ok(())
            }
        }
    }

    /// Install or update a breakpoint at `runtime_addr`, optionally
    /// guarded by a condition (`reg==value` or `reg!=value`; `None` or
    /// empty clears the condition and makes it unconditional). On a
    /// hit the condition is evaluated with the hit registers, and a
    /// false condition resumes execution without reporting a stop.
    pub fn set_breakpoint_with_condition(
        &mut self,
        runtime_addr: u64,
        condition: Option<&str>,
    ) -> Result<(), String> {
        let parsed = match condition.map(str::trim).filter(|s| !s.is_empty()) {
            Some(text) => Some(BreakpointCondition::parse(text)?),
            None => None,
        };
        match &mut self.inner {
            Backend::Native(n) => {
                let r = n.set_breakpoint_with_condition(runtime_addr, parsed);
                self.load_bias = n.load_bias;
                self.exe_path = n.exe_path.clone();
                self.exited = n.exited;
                r
            }
            Backend::Gdb(g) => {
                if !g.breakpoints.contains(&runtime_addr) {
                    g.stub.set_breakpoint(runtime_addr)?;
                    g.breakpoints.insert(runtime_addr);
                }
                match parsed {
                    Some(cond) => {
                        g.conditions.insert(runtime_addr, cond);
                    }
                    None => {
                        g.conditions.remove(&runtime_addr);
                    }
                }
                Ok(())
            }
        }
    }

    pub fn remove_breakpoint(&mut self, runtime_addr: u64) -> Result<(), String> {
        match &mut self.inner {
            Backend::Native(n) => {
                let r = n.remove_breakpoint(runtime_addr);
                self.load_bias = n.load_bias;
                self.exe_path = n.exe_path.clone();
                self.exited = n.exited;
                r
            }
            Backend::Gdb(g) => {
                g.stub.remove_breakpoint(runtime_addr)?;
                g.breakpoints.remove(&runtime_addr);
                g.conditions.remove(&runtime_addr);
                Ok(())
            }
        }
    }

    pub fn toggle_breakpoint(&mut self, runtime_addr: u64) -> Result<bool, String> {
        match &mut self.inner {
            Backend::Native(n) => {
                let r = n.toggle_breakpoint(runtime_addr);
                self.load_bias = n.load_bias;
                self.exe_path = n.exe_path.clone();
                self.exited = n.exited;
                r
            }
            Backend::Gdb(g) => {
                if g.breakpoints.contains(&runtime_addr) {
                    g.stub.remove_breakpoint(runtime_addr)?;
                    g.breakpoints.remove(&runtime_addr);
                    g.conditions.remove(&runtime_addr);
                    Ok(false)
                } else {
                    g.stub.set_breakpoint(runtime_addr)?;
                    g.breakpoints.insert(runtime_addr);
                    g.conditions.remove(&runtime_addr);
                    Ok(true)
                }
            }
        }
    }

    pub fn breakpoints(&self) -> Vec<u64> {
        match &self.inner {
            Backend::Native(n) => n.breakpoints(),
            Backend::Gdb(g) => g.breakpoints.iter().copied().collect(),
        }
    }

    /// Install a hardware watchpoint at `runtime_addr` (see
    /// `runtime_addr` for static addresses) and return its backend
    /// slot. Only the Linux native backend supports watchpoints;
    /// the GDB backend and other platforms report unsupported.
    pub fn set_watchpoint(
        &mut self,
        runtime_addr: u64,
        kind: WatchKind,
        len: u64,
    ) -> Result<usize, String> {
        if !matches!(len, 1 | 2 | 4 | 8) {
            return Err(format!("watchpoint length must be 1, 2, 4 or 8, got {len}"));
        }
        match &mut self.inner {
            #[cfg(target_os = "linux")]
            Backend::Native(n) => {
                let kind = match kind {
                    WatchKind::Write => NativeDebugger::WATCH_WRITE,
                    WatchKind::Read => NativeDebugger::WATCH_READ,
                    WatchKind::Access => NativeDebugger::WATCH_READ_WRITE,
                    WatchKind::Exec => NativeDebugger::WATCH_EXEC,
                };
                let len = match len {
                    1 => NativeDebugger::WATCH_LEN_1,
                    2 => NativeDebugger::WATCH_LEN_2,
                    4 => NativeDebugger::WATCH_LEN_4,
                    _ => NativeDebugger::WATCH_LEN_8,
                };
                let r = n.set_watchpoint(runtime_addr, kind, len);
                self.load_bias = n.load_bias;
                self.exe_path = n.exe_path.clone();
                self.exited = n.exited;
                r
            }
            #[cfg(not(target_os = "linux"))]
            Backend::Native(_) => {
                Err("watchpoints unsupported by this platform's native backend".to_string())
            }
            Backend::Gdb(_) => Err("watchpoints unsupported by the gdb backend".to_string()),
        }
    }

    /// Remove the watchpoint in backend `slot` (see `set_watchpoint`).
    pub fn remove_watchpoint(&mut self, slot: usize) -> Result<(), String> {
        match &mut self.inner {
            #[cfg(target_os = "linux")]
            Backend::Native(n) => {
                let r = n.remove_watchpoint(slot);
                self.load_bias = n.load_bias;
                self.exe_path = n.exe_path.clone();
                self.exited = n.exited;
                r
            }
            #[cfg(not(target_os = "linux"))]
            Backend::Native(_) => {
                Err("watchpoints unsupported by this platform's native backend".to_string())
            }
            Backend::Gdb(_) => Err("watchpoints unsupported by the gdb backend".to_string()),
        }
    }

    /// Installed hardware watchpoints, lowest slot first. Empty
    /// unless the Linux native backend has watchpoints installed.
    pub fn watchpoints(&self) -> Vec<Watchpoint> {
        match &self.inner {
            #[cfg(target_os = "linux")]
            Backend::Native(n) => n
                .watchpoints()
                .iter()
                .map(|w| Watchpoint {
                    slot: w.slot,
                    addr: w.addr,
                    kind: match w.kind {
                        imp::WatchKind::Exec => WatchKind::Exec,
                        imp::WatchKind::Read => WatchKind::Read,
                        imp::WatchKind::Write => WatchKind::Write,
                        imp::WatchKind::ReadWrite => WatchKind::Access,
                    },
                    len: w.len.bytes(),
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn registers(&self) -> Result<Registers, String> {
        match &self.inner {
            Backend::Native(n) => n.registers(),
            Backend::Gdb(g) => {
                let regs = g
                    .last_regs
                    .as_ref()
                    .ok_or_else(|| "no registers (target not stopped yet)".to_string())?;
                gdb_regs_to_x86(regs)
            }
        }
    }

    pub fn set_register(&mut self, name: &str, value: u64) -> Result<(), String> {
        match &mut self.inner {
            Backend::Native(n) => {
                let r = n.set_register(name, value);
                self.load_bias = n.load_bias;
                self.exe_path = n.exe_path.clone();
                self.exited = n.exited;
                r
            }
            Backend::Gdb(g) => {
                let mut regs = g
                    .last_regs
                    .clone()
                    .ok_or_else(|| "no registers (target not stopped yet)".to_string())?;
                if !regs.set(name, value) {
                    return Err(format!("unknown register {name}"));
                }
                g.stub.write_regs(&regs)?;
                g.last_regs = Some(regs);
                Ok(())
            }
        }
    }

    pub fn read_memory(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        match &mut self.inner {
            Backend::Native(n) => n.read_memory(addr, len),
            Backend::Gdb(g) => g.stub.read_mem(addr, len),
        }
    }

    /// Write `data` at `addr`. No native backend exposes a public
    /// memory write yet, so the native arm reports unsupported.
    pub fn write_memory(&mut self, addr: u64, data: &[u8]) -> Result<(), String> {
        match &mut self.inner {
            Backend::Native(_) => Err("write_memory unsupported by native backend yet".to_string()),
            Backend::Gdb(g) => g.stub.write_mem(addr, data),
        }
    }

    pub fn stack(&mut self, count: usize) -> Vec<(u64, u64)> {
        match &mut self.inner {
            Backend::Native(n) => n.stack(count),
            Backend::Gdb(g) => {
                let Some(regs) = g.last_regs.clone() else {
                    return Vec::new();
                };
                let sp = regs.sp();
                let bytes = match g.stub.read_mem(sp, count * 8) {
                    Ok(b) => b,
                    Err(_) => return Vec::new(),
                };
                bytes
                    .chunks_exact(8)
                    .enumerate()
                    .map(|(i, c)| {
                        (
                            sp + (i as u64) * 8,
                            u64::from_le_bytes(c.try_into().unwrap()),
                        )
                    })
                    .collect()
            }
        }
    }

    pub fn unwind_frames(&mut self, max_frames: usize) -> Vec<FrameInfo> {
        if let Backend::Native(n) = &self.inner {
            return n.unwind_frames(max_frames);
        }
        let Ok(regs) = self.registers() else {
            return Vec::new();
        };
        unwind_stack_frames(
            &regs,
            max_frames,
            |addr| read_qword_at(self, addr),
            |_| None,
        )
    }

    /// Walk the call stack from the current registers using the
    /// frame-pointer chain and, when `cfa_rule` supplies one for a
    /// frame's pc, the CFA rule. Frames are returned as
    /// `(runtime_pc, symbol)` up to `max_frames` (clamped to
    /// [`MAX_STACK_FRAMES`]); `symbol` is whatever `symbol` resolves
    /// for that pc.
    pub fn call_stack_with<C, S>(
        &mut self,
        max_frames: usize,
        cfa_rule: C,
        symbol: S,
    ) -> Vec<(u64, Option<String>)>
    where
        C: Fn(u64) -> Option<CfaRule>,
        S: Fn(u64) -> Option<String>,
    {
        let Ok(regs) = self.registers() else {
            return Vec::new();
        };
        call_stack_entries(
            &regs,
            max_frames,
            |addr| read_qword_at(self, addr),
            cfa_rule,
            symbol,
        )
    }

    /// Unresolved call stack: frame-pointer/CFA walk with no CFA rule
    /// input and no symbol resolver (names are `None`).
    pub fn call_stack(&mut self, max_frames: usize) -> Vec<(u64, Option<String>)> {
        self.call_stack_with(max_frames, |_| None, |_| None)
    }

    pub fn detach(&mut self) {
        match &mut self.inner {
            Backend::Native(n) => n.detach(),
            Backend::Gdb(g) => {
                let _ = g.stub.detach();
            }
        }
        self.exited = self.exited.or(Some(0));
    }
}

fn read_qword_at(dbg: &mut Debugger, addr: u64) -> Option<u64> {
    let bytes = dbg.read_memory(addr, 8).ok()?;
    let bytes: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn frame_pointer_step<F: FnMut(u64) -> Option<u64>>(rbp: u64, read: &mut F) -> Option<(u64, u64)> {
    if rbp == 0 {
        return None;
    }
    let next_rbp = read(rbp)?;
    if next_rbp <= rbp {
        return None;
    }
    let return_addr = read(rbp.checked_add(8)?)?;
    if return_addr == 0 {
        return None;
    }
    Some((next_rbp, return_addr))
}

fn cfa_register_value(reg: &str, rsp: u64, rbp: u64) -> Option<u64> {
    match reg {
        "rsp" | "sp" => Some(rsp),
        "rbp" | "fp" | "x29" => Some(rbp),
        _ => None,
    }
}

fn cfa_step<F: FnMut(u64) -> Option<u64>>(
    rsp: u64,
    rbp: u64,
    rule: &CfaRule,
    read: &mut F,
) -> Option<(u64, u64, u64)> {
    let base = cfa_register_value(&rule.register, rsp, rbp)?;
    if base == 0 {
        return None;
    }
    let cfa = if rule.offset >= 0 {
        base.checked_add(rule.offset as u64)?
    } else {
        base.checked_sub(rule.offset.unsigned_abs())?
    };
    if cfa == 0 || cfa <= rsp {
        return None;
    }
    let fp_relative = matches!(rule.register.as_str(), "rbp" | "fp" | "x29");
    if fp_relative && cfa <= rbp {
        return None;
    }
    let return_addr = read(cfa.checked_sub(8)?)?;
    if return_addr == 0 {
        return None;
    }
    let next_rbp = if fp_relative {
        let saved = read(cfa.checked_sub(16)?)?;
        if saved > rbp { saved } else { 0 }
    } else {
        0
    };
    Some((return_addr, cfa, next_rbp))
}

/// Pure stack unwind used by the debugger wrapper, the native
/// backends' `unwind_frames`, and tests. Frame 0 is the live
/// `rip`/`rsp`/`rbp`. Each further frame first tries the CFA rule for
/// the current pc (`[cfa - 8]` is the return address; an
/// rbp/fp-relative rule also reads the saved pointer at
/// `[cfa - 16]`), then falls back to the rbp/fp chain at `[rbp]` /
/// `[rbp + 8]`. The walk stops at `max_frames` clamped to
/// [`MAX_STACK_FRAMES`], a failed/zero read, a zero or non-increasing
/// rbp, a CFA that does not advance past the current rsp, or a
/// repeated CFA/rbp (cycles).
pub fn unwind_stack_frames<F, C>(
    regs: &Registers,
    max_frames: usize,
    mut read: F,
    cfa_rule: C,
) -> Vec<FrameInfo>
where
    F: FnMut(u64) -> Option<u64>,
    C: Fn(u64) -> Option<CfaRule>,
{
    let limit = max_frames.min(MAX_STACK_FRAMES);
    if limit == 0 {
        return Vec::new();
    }
    let mut frames = Vec::with_capacity(limit);
    frames.push(FrameInfo {
        rip: regs.rip,
        rsp: regs.rsp,
        rbp: regs.rbp,
        func_addr: None,
    });
    let mut seen_cfa = BTreeSet::new();
    let mut seen_rbp = BTreeSet::new();
    while frames.len() < limit {
        let cur = frames[frames.len() - 1];
        let mut next: Option<FrameInfo> = None;
        if let Some(rule) = cfa_rule(cur.rip) {
            if let Some((rip, cfa, next_rbp)) = cfa_step(cur.rsp, cur.rbp, &rule, &mut read) {
                if cfa > cur.rsp && seen_cfa.insert(cfa) {
                    next = Some(FrameInfo {
                        rip,
                        rsp: cfa,
                        rbp: next_rbp,
                        func_addr: None,
                    });
                }
            }
        }
        if next.is_none() {
            if let Some((next_rbp, rip)) = frame_pointer_step(cur.rbp, &mut read) {
                if let Some(caller_rsp) = cur.rbp.checked_add(16) {
                    if caller_rsp > cur.rsp
                        && seen_rbp.insert(cur.rbp)
                        && seen_cfa.insert(caller_rsp)
                    {
                        next = Some(FrameInfo {
                            rip,
                            rsp: caller_rsp,
                            rbp: next_rbp,
                            func_addr: None,
                        });
                    }
                }
            }
        }
        match next {
            Some(frame) => frames.push(frame),
            None => break,
        }
    }
    frames
}

/// Stack unwind returning `(runtime_pc, resolved symbol)` pairs.
pub fn call_stack_entries<F, C, S>(
    regs: &Registers,
    max_frames: usize,
    mut read: F,
    cfa_rule: C,
    symbol: S,
) -> Vec<(u64, Option<String>)>
where
    F: FnMut(u64) -> Option<u64>,
    C: Fn(u64) -> Option<CfaRule>,
    S: Fn(u64) -> Option<String>,
{
    let frames = unwind_stack_frames(regs, max_frames, |addr| read(addr), cfa_rule);
    frames
        .into_iter()
        .map(|frame| (frame.rip, symbol(frame.rip)))
        .collect()
}

/// Convert a `.eh_frame` / `.debug_frame` CFA rule for `runtime_pc`
/// into a [`CfaRule`]. Only x86-64 is decoded (the DWARF register
/// mapping in `symbols::dwarf` is AMD64's); other architectures get
/// the frame-pointer chain only.
pub fn dwarf_cfa_rule_at(
    db: &crate::model::Database,
    runtime_pc: u64,
    load_bias: u64,
) -> Option<CfaRule> {
    let is_x86_64 = db.isa == "x86_64" || db.arch.contains("x86") || db.arch.contains("amd64");
    if !is_x86_64 {
        return None;
    }
    let static_pc = runtime_pc.wrapping_sub(load_bias);
    let (reg, offset) = crate::symbols::dwarf::cfa_rule_at(db, static_pc, 8)?;
    let name = crate::symbols::dwarf::x86_64_dwarf_reg_name(reg)?;
    Some(CfaRule::new(name, offset))
}

/// Load the executable as a database for frame symbols/CFA rules in
/// the headless `--debug-run` session. Best effort: failure leaves
/// frames address-only and frame-pointer-only.
pub(crate) fn symbol_db_for_exe(path: &Path) -> Option<crate::model::Database> {
    let bytes = std::fs::read(path).ok()?;
    crate::formats::load(&bytes, Some(path.to_path_buf())).ok()
}

pub(crate) fn format_call_stack_lines(frames: &[(u64, Option<String>)]) -> Vec<String> {
    if frames.is_empty() {
        return Vec::new();
    }
    let mut lines = vec!["[frames]".to_string()];
    for (index, (addr, name)) in frames.iter().enumerate() {
        match name {
            Some(name) => lines.push(format!("[frame] #{index} 0x{addr:X} {name}")),
            None => lines.push(format!("[frame] #{index} 0x{addr:X}")),
        }
    }
    lines
}

/// Re-read registers from the stub, keeping the last known set when
/// the read fails so callers can still fall back to a plain step.
fn gdb_refresh_regs(g: &mut GdbState) -> Option<super::debugger_gdb::GdbRegs> {
    if let Ok(regs) = g.stub.read_regs() {
        g.last_regs = Some(regs);
    }
    g.last_regs.clone()
}

fn gdb_read_u64(g: &mut GdbState, addr: u64) -> Option<u64> {
    let bytes = g.stub.read_mem(addr, 8).ok()?;
    let bytes: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Continue until `target` stops the target (or an exit, another
/// breakpoint or a signal stops it first), leaving no temporary
/// breakpoint behind. A breakpoint the user already had at `target`
/// stays in place.
fn gdb_continue_to(
    g: &mut GdbState,
    target: u64,
) -> Result<super::debugger_gdb::StopReply, String> {
    let pre_existing = g.breakpoints.contains(&target);
    if !pre_existing {
        g.stub.set_breakpoint(target)?;
        g.breakpoints.insert(target);
    }
    let result = g.stub.cont();
    if !pre_existing {
        // Best effort: the target may have exited during `cont`.
        let _ = g.stub.remove_breakpoint(target);
        g.breakpoints.remove(&target);
    }
    result
}

/// Address after the call at pc, when the instruction there is a call
/// the local decoder knows: decoded directly on x86-64, and on
/// AArch64 from the fixed 4-byte instruction (`BL` via the sweep
/// decoder, `BLR` by its encoding, which the sweep leaves as `.inst`).
fn gdb_call_return(g: &mut GdbState, regs: &super::debugger_gdb::GdbRegs) -> Option<u64> {
    let pc = regs.pc();
    match g.stub.arch() {
        super::debugger_gdb::GdbArch::X86_64 => {
            let code = g.stub.read_mem(pc, 16).ok()?;
            let d = crate::isa::x86_64::decode(&code, pc)?;
            if d.kind == crate::model::InstrKind::Call && d.len > 0 {
                pc.checked_add(d.len as u64)
            } else {
                None
            }
        }
        super::debugger_gdb::GdbArch::Aarch64 => {
            let code = g.stub.read_mem(pc, 4).ok()?;
            if code.len() < 4 {
                return None;
            }
            let word = u32::from_le_bytes(code[0..4].try_into().unwrap());
            if word & 0xffff_fc00 == 0xd63f_0000 {
                return pc.checked_add(4);
            }
            let ins = crate::isa::aarch64::sweep(&code, pc, true)
                .into_iter()
                .next()?;
            if ins.kind == crate::model::InstrKind::Call {
                pc.checked_add(ins.bytes.len() as u64)
            } else {
                None
            }
        }
    }
}

/// Saved-frame return address at frame pointer `fp`:
/// `[fp]` is the caller's frame pointer, `[fp + 8]` the address
/// execution resumes at in the caller. The chain is rejected when it
/// runs backwards (a non-zero saved pointer at or below `fp`), which
/// means `fp` is not a frame base; a saved pointer of 0 is the
/// outermost frame and its return address still counts.
fn gdb_frame_return(g: &mut GdbState, fp: u64) -> Option<u64> {
    if fp == 0 {
        return None;
    }
    let bytes = g.stub.read_mem(fp, 16).ok()?;
    if bytes.len() < 16 {
        return None;
    }
    let saved_fp = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let ret = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    if ret == 0 || (saved_fp != 0 && saved_fp <= fp) {
        return None;
    }
    Some(ret)
}

/// Address step-out should stop at: the exact return address when pc
/// is on a `ret` (`[rsp]` on x86-64, `x30` on AArch64), otherwise the
/// return address saved in the current frame (`[rbp + 8]`, resp.
/// `[x29 + 8]`). `None` when neither is available.
fn gdb_step_out_target(g: &mut GdbState, regs: &super::debugger_gdb::GdbRegs) -> Option<u64> {
    match regs {
        super::debugger_gdb::GdbRegs::X86_64(r) => {
            let at_ret = g
                .stub
                .read_mem(r.rip, 16)
                .ok()
                .and_then(|code| crate::isa::x86_64::decode(&code, r.rip))
                .map_or(false, |d| d.kind == crate::model::InstrKind::Ret);
            if at_ret {
                return gdb_read_u64(g, r.rsp).filter(|a| *a != 0);
            }
            gdb_frame_return(g, r.rbp)
        }
        super::debugger_gdb::GdbRegs::Aarch64(r) => {
            let at_ret = g
                .stub
                .read_mem(r.pc, 4)
                .ok()
                .filter(|code| code.len() >= 4)
                .and_then(|code| {
                    crate::isa::aarch64::sweep(&code, r.pc, true)
                        .into_iter()
                        .next()
                })
                .map_or(false, |ins| ins.kind == crate::model::InstrKind::Ret);
            if at_ret {
                return Some(r.x[30]).filter(|a| *a != 0);
            }
            gdb_frame_return(g, r.x[29])
        }
    }
}

fn gdb_regs_to_x86(regs: &super::debugger_gdb::GdbRegs) -> Result<Registers, String> {
    match regs {
        super::debugger_gdb::GdbRegs::X86_64(r) => Ok(Registers {
            rax: r.rax,
            rbx: r.rbx,
            rcx: r.rcx,
            rdx: r.rdx,
            rsi: r.rsi,
            rdi: r.rdi,
            rbp: r.rbp,
            rsp: r.rsp,
            r8: r.r8,
            r9: r.r9,
            r10: r.r10,
            r11: r.r11,
            r12: r.r12,
            r13: r.r13,
            r14: r.r14,
            r15: r.r15,
            rip: r.rip,
            eflags: r.eflags as u64,
        }),
        super::debugger_gdb::GdbRegs::Aarch64(r) => {
            // Best-effort mapping for the existing x86_64-shaped UI.
            Ok(Registers {
                rax: r.x[0],
                rbx: r.x[1],
                rcx: r.x[2],
                rdx: r.x[3],
                rsi: r.x[4],
                rdi: r.x[5],
                rbp: r.x[29],
                rsp: r.sp,
                r8: r.x[8],
                r9: r.x[9],
                r10: r.x[10],
                r11: r.x[11],
                r12: r.x[12],
                r13: r.x[13],
                r14: r.x[14],
                r15: r.x[15],
                rip: r.pc,
                eflags: r.cpsr as u64,
            })
        }
    }
}

/// Headless native ptrace session (Linux). Kept for `--debug-run`.
pub fn headless_session(
    exe: &Path,
    expected_base: u64,
    static_breakpoints: &[u64],
) -> Result<Vec<String>, String> {
    imp::headless_session(exe, expected_base, static_breakpoints)
}

/// Headless GDB-stub session used by `--debug-gdb`.
pub fn headless_gdb_session(
    addr: &str,
    arch: &str,
    static_breakpoints: &[u64],
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let mut dbg = Debugger::connect_gdb(addr, arch)?;
    eprintln!("[gdb] connected to {addr} ({arch})");
    lines.push(format!("[gdb] connected to {addr} ({arch})"));
    // QEMU starts already stopped: `?` reports that stop. It must be asked
    // before continuing; breakpoints are set while still stopped.
    eprintln!("[gdb] querying initial stop reason (?)");
    if let Backend::Gdb(ref mut g) = dbg.inner {
        match g.stub.stop_reason() {
            Ok(stop) => {
                eprintln!("[gdb] initial stop: {}", stop.description());
                lines.push(format!("[gdb] stop: {}", stop.description()));
            }
            Err(e) => {
                eprintln!("[gdb] stop reason unavailable: {e}");
                lines.push(format!("[gdb] stop reason unavailable: {e}"));
            }
        }
    }
    for &bp in static_breakpoints {
        eprintln!("[gdb] setting breakpoint at 0x{bp:X} (Z0)");
        match dbg.set_breakpoint(bp) {
            Ok(()) => lines.push(format!("[gdb] breakpoint at 0x{bp:X}")),
            Err(e) => lines.push(format!("[gdb] breakpoint failed at 0x{bp:X}: {e}")),
        }
    }
    // Continue to the breakpoint (or exit); its handler reads registers (`g`).
    eprintln!("[gdb] continuing (c) ...");
    match dbg.continue_() {
        Ok(ev) => {
            eprintln!("[gdb] continue -> {ev:?}");
            lines.push(format!("[gdb] continue -> {ev:?}"));
        }
        Err(e) => {
            eprintln!("[gdb] continue failed: {e}");
            lines.push(format!("[gdb] continue failed: {e}"));
        }
    }
    eprintln!("[gdb] reading registers (g) ...");
    if let Ok(regs) = dbg.registers() {
        eprintln!(
            "[gdb] rip=0x{:X} rsp=0x{:X} rbp=0x{:X} rax=0x{:X}",
            regs.rip, regs.rsp, regs.rbp, regs.rax
        );
        lines.push(format!(
            "[gdb] rip=0x{:X} rsp=0x{:X} rbp=0x{:X} rax=0x{:X}",
            regs.rip, regs.rsp, regs.rbp, regs.rax
        ));
        for name in Registers::NAMES {
            if let Some(val) = regs.get(name) {
                lines.push(format!("[reg] {name} = 0x{val:016X}"));
            }
        }
    }
    eprintln!("[gdb] reading stack (m) ...");
    let stack = dbg.stack(8);
    if !stack.is_empty() {
        lines.push("[stack]".to_string());
        for (addr, val) in stack {
            lines.push(format!("[stack] 0x{addr:X}: 0x{val:016X}"));
        }
    }
    let frames = dbg.call_stack(32);
    lines.extend(format_call_stack_lines(&frames));
    // Step once to prove control, then continue to exit/next stop.
    eprintln!("[gdb] stepping (s) ...");
    match dbg.step_into() {
        Ok(ev) => {
            eprintln!("[gdb] step -> {ev:?}");
            lines.push(format!("[gdb] step -> {:?}", ev));
        }
        Err(e) => {
            eprintln!("[gdb] step failed: {e}");
            lines.push(format!("[gdb] step failed: {e}"));
        }
    }
    eprintln!("[gdb] continuing (c) ...");
    match dbg.continue_() {
        Ok(ev) => {
            eprintln!("[gdb] continue -> {ev:?}");
            lines.push(format!("[gdb] continue -> {ev:?}"));
        }
        Err(e) => {
            eprintln!("[gdb] continue failed: {e}");
            lines.push(format!("[gdb] continue failed: {e}"));
        }
    }
    Ok(lines)
}
