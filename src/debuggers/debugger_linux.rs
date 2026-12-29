//! Linux ptrace debugger backend for x86-64 ELF children: spawn under
//! `PTRACE_TRACEME`, software breakpoints (`int3` patching with
//! peek/poke), hardware watchpoints (DR0-DR3/DR7 via
//! `PEEKUSER`/`POKEUSER`), continue, single-step, step-over (temp
//! breakpoint after a call), step-out (temp breakpoint at the return
//! address), `GETREGS`/`SETREGS` register access, stack/memory reads
//! and frame-pointer stack unwinding.
//!
//! Threads: `PTRACE_O_TRACEFORK|PTRACE_O_TRACEVFORK|PTRACE_O_TRACECLONE`
//! are set on the main thread at launch and on every newly discovered
//! thread at its initial stop, and all waits use `waitpid(-1, __WALL)`,
//! so clone/fork events and the initial `SIGSTOP` of each new thread are
//! consumed inside the wait loop and each new tid joins the thread map.
//! The model is stop-the-world, simplified: between public calls every
//! known thread is stopped; a resume runs every stopped thread (the
//! current one with the requested operation, the rest with
//! `PTRACE_CONT`), and the first real stop freezes the rest (see
//! `freeze_others`) before the call returns, with that thread selected
//! as the current tid for register/memory access. A non-main thread
//! exiting is consumed silently; the main tid exiting is the terminal
//! `Exited` report (any other tids still in the map at that point stay
//! listed for `detach`). `load_bias` stays the main executable's: a
//! traced fork child that `exec`s a different image is followed as a
//! thread but its addresses are not rebased.
//!
//! Syscalls: `PTRACE_O_TRACESYSGOOD` is not set and no
//! `PTRACE_SYSCALL` request is issued, so the kernel delivers no
//! syscall-enter/exit stops; stepping a `syscall` instruction
//! single-steps it whole, and a stray `SIGTRAP|0x80` stop would be
//! consumed inside the wait loop rather than reported.
//!
//! Waits are blocking: the UI's debugger buttons therefore freeze the
//! window while the child runs (short-lived debuggees are the target
//! scope - see the README limitations).
//!
//! Status: ESTABLISHED

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_int, c_long, c_ulong, c_void};
use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

const PTRACE_TRACEME: c_int = 0;
const PTRACE_PEEKTEXT: c_int = 1;
const PTRACE_PEEKDATA: c_int = 2;
const PTRACE_PEEKUSER: c_int = 3;
const PTRACE_POKETEXT: c_int = 4;
const PTRACE_POKEUSER: c_int = 6;
const PTRACE_CONT: c_int = 7;
const PTRACE_SINGLESTEP: c_int = 9;
const PTRACE_GETREGS: c_int = 12;
const PTRACE_SETREGS: c_int = 13;
const PTRACE_ATTACH: c_int = 16;
const PTRACE_DETACH: c_int = 17;
const PTRACE_SETOPTIONS: c_int = 0x4200;
const PTRACE_GETEVENTMSG: c_int = 0x4201;
const PTRACE_INTERRUPT: c_int = 0x4207;

/// Ptrace event numbers (`status >> 16` at a SIGTRAP stop).
const PTRACE_EVENT_FORK: i32 = 1;
const PTRACE_EVENT_VFORK: i32 = 2;
const PTRACE_EVENT_CLONE: i32 = 3;
const PTRACE_EVENT_STOP: i32 = 128;

/// `PTRACE_O_*` options are `1 << event`; these three make the kernel
/// auto-trace fork/vfork/clone children and report each creation to
/// `waitpid(-1, __WALL)` (new tid via `PTRACE_GETEVENTMSG`).
const PTRACE_O_TRACEFORK: c_int = 1 << PTRACE_EVENT_FORK;
const PTRACE_O_TRACEVFORK: c_int = 1 << PTRACE_EVENT_VFORK;
const PTRACE_O_TRACECLONE: c_int = 1 << PTRACE_EVENT_CLONE;
const TRACE_OPTIONS: c_int = PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;

/// `waitpid` option: report stop/exit of any traced thread, not just
/// the main pid.
const __WALL: c_int = 0x4000_0000;

const SIGTRAP: i32 = 5;
const SIGKILL: i32 = 9;
const SIGCHLD: i32 = 17;
const SIGSTOP: i32 = 19;

/// Syscall-enter/exit stop signal: delivered as `SIGTRAP | 0x80`
/// when `PTRACE_O_TRACESYSGOOD` is set, with the entry/exit code
/// from `PTRACE_GETEVENTMSG`. `TRACE_OPTIONS` deliberately excludes
/// that option (and no `PTRACE_SYSCALL` request is ever issued), so
/// the kernel sends no syscall stops; one arriving anyway is
/// consumed internally (see `wait_event_resuming`).
const SIGTRAP_SYSCALL_STOP: i32 = SIGTRAP | 0x80;
const PTRACE_EVENTMSG_SYSCALL_ENTRY: i32 = 1;
const PTRACE_EVENTMSG_SYSCALL_EXIT: i32 = 2;

/// Byte offsets of the debug registers in `struct user` for
/// `PTRACE_PEEKUSER`/`POKEUSER` (`addr` = offset). Verified against
/// the host's `/usr/include/x86_64-linux-gnu/sys/user.h` (x86-64
/// `struct user`, whose last member is `u_debugreg[8]`) with an
/// `offsetof` probe: `sizeof(struct user) == 912`, `u_debugreg[0]`
/// at 848, each entry 8 bytes, so DR6 = 848 + 6*8 = 896 and
/// DR7 = 848 + 7*8 = 904.
const USER_DEBUGREG_BASE: u64 = 848;
const USER_DR6_OFFSET: u64 = 896;
const USER_DR7_OFFSET: u64 = 904;
/// DR7 exact-match bits LE (bit 8) and GE (bit 9); never set here.
const DR7_LE_GE_MASK: u64 = 0x300;

fn debugreg_offset(slot: usize) -> u64 {
    USER_DEBUGREG_BASE + slot as u64 * 8
}

/// DR7 fields owned by `slot`: L/G enable (bits `2*slot`, `2*slot+1`)
/// plus the R/W (bits `16+4*slot`) and LEN (bits `18+4*slot`) fields.
fn dr7_slot_mask(slot: usize) -> u64 {
    (0b11 << (slot * 2)) | (0b11 << (16 + slot * 4)) | (0b11 << (18 + slot * 4))
}

unsafe extern "C" {
    fn ptrace(request: c_int, pid: i32, addr: *mut c_void, data: *mut c_void) -> c_long;
    fn waitpid(pid: i32, status: *mut c_int, options: c_int) -> i32;
    fn __errno_location() -> *mut c_int;
    fn kill(pid: i32, sig: c_int) -> c_int;
    fn tgkill(tgid: i32, tid: i32, sig: c_int) -> c_int;
}

fn errno() -> i32 {
    unsafe { *__errno_location() }
}
fn clear_errno() {
    unsafe { *__errno_location() = 0 };
}

fn ptrace_call(request: c_int, pid: i32, addr: u64, data: u64) -> Result<c_long, String> {
    clear_errno();
    let rc = unsafe { ptrace(request, pid, addr as *mut c_void, data as *mut c_void) };
    if rc == -1 && errno() != 0 {
        return Err(format!(
            "ptrace({request}) failed: {}",
            io::Error::from_raw_os_error(errno())
        ));
    }
    Ok(rc)
}

/// x86-64 `struct user_regs_struct` (27 unsigned long fields).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UserRegs {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    rbp: u64,
    rbx: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rax: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    orig_rax: u64,
    rip: u64,
    cs: u64,
    eflags: u64,
    rsp: u64,
    ss: u64,
    fs_base: u64,
    gs_base: u64,
    ds: u64,
    es: u64,
    fs: u64,
    gs: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Registers {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub eflags: u64,
}

impl Registers {
    pub const NAMES: [&str; 18] = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rip", "eflags",
    ];

    pub fn get(&self, name: &str) -> Option<u64> {
        Some(match name {
            "rax" => self.rax,
            "rbx" => self.rbx,
            "rcx" => self.rcx,
            "rdx" => self.rdx,
            "rsi" => self.rsi,
            "rdi" => self.rdi,
            "rbp" => self.rbp,
            "rsp" => self.rsp,
            "r8" => self.r8,
            "r9" => self.r9,
            "r10" => self.r10,
            "r11" => self.r11,
            "r12" => self.r12,
            "r13" => self.r13,
            "r14" => self.r14,
            "r15" => self.r15,
            "rip" => self.rip,
            "eflags" => self.eflags,
            _ => return None,
        })
    }

    pub fn set(&mut self, name: &str, value: u64) -> bool {
        match name {
            "rax" => self.rax = value,
            "rbx" => self.rbx = value,
            "rcx" => self.rcx = value,
            "rdx" => self.rdx = value,
            "rsi" => self.rsi = value,
            "rdi" => self.rdi = value,
            "rbp" => self.rbp = value,
            "rsp" => self.rsp = value,
            "r8" => self.r8 = value,
            "r9" => self.r9 = value,
            "r10" => self.r10 = value,
            "r11" => self.r11 = value,
            "r12" => self.r12 = value,
            "r13" => self.r13 = value,
            "r14" => self.r14 = value,
            "r15" => self.r15 = value,
            "rip" => self.rip = value,
            "eflags" => self.eflags = value,
            _ => return false,
        }
        true
    }
}

/// One frame from [`Debugger::unwind_frames`]. `func_addr` is left
/// `None` by the unwinder; the caller resolves it from `rip`
/// (e.g. against the loaded database).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameInfo {
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub func_addr: Option<u64>,
}

/// Pure rbp-chain step: reads the saved rbp at `rbp` and the return
/// address at `rbp + 8` via `read`. Returns
/// `Some((next_rbp, return_addr))`, or `None` when the chain ends or
/// is corrupt: `rbp == 0`, either read fails (`rbp + 8` overflowing
/// included), or `next_rbp <= rbp`, which covers a saved rbp of 0,
/// a self-cycle and a decreasing/corrupt link. Alignment of `rbp`
/// is not checked.
pub fn next_frame(rbp: u64, read: impl Fn(u64) -> Option<u64>) -> Option<(u64, u64)> {
    if rbp == 0 {
        return None;
    }
    let next_rbp = read(rbp)?;
    if next_rbp <= rbp {
        return None;
    }
    let return_addr = read(rbp.checked_add(8)?)?;
    Some((next_rbp, return_addr))
}

#[derive(Clone, Debug)]
pub enum DebugEvent {
    Stopped { reason: String },
    Exited(i32),
}

#[derive(Clone, Debug)]
struct Breakpoint {
    original: u8,
    inserted: bool,
    temporary: bool,
    condition: Option<super::BreakpointCondition>,
}

/// Per-thread bookkeeping. `stopped` is the tracer's view: true while
/// the thread is in a ptrace-stop the wait loop has consumed (or, for a
/// just-cloned tid, false until its initial `SIGSTOP` stop arrives).
#[derive(Clone, Copy, Debug, Default)]
struct ThreadState {
    stopped: bool,
}

/// Hardware watchpoint trigger kind (DR7 R/W field per slot).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WatchKind {
    /// Instruction execution at the address.
    Exec,
    /// Data read. x86 has no read-only encoding: this uses R/W = 11
    /// (read-or-write), so it also fires on writes.
    Read,
    /// Data write only (R/W = 01).
    Write,
    /// Data read or write (R/W = 11).
    ReadWrite,
}

impl WatchKind {
    fn dr7_rw_bits(self) -> u64 {
        match self {
            WatchKind::Exec => 0b00,
            WatchKind::Write => 0b01,
            WatchKind::Read | WatchKind::ReadWrite => 0b11,
        }
    }
}

/// Hardware watchpoint length in bytes (DR7 LEN field per slot:
/// 1 = 00, 2 = 01, 4 = 11, 8 = 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WatchLen {
    B1,
    B2,
    B4,
    B8,
}

impl WatchLen {
    pub fn bytes(self) -> u64 {
        match self {
            WatchLen::B1 => 1,
            WatchLen::B2 => 2,
            WatchLen::B4 => 4,
            WatchLen::B8 => 8,
        }
    }

    fn dr7_len_bits(self) -> u64 {
        match self {
            WatchLen::B1 => 0b00,
            WatchLen::B2 => 0b01,
            WatchLen::B4 => 0b11,
            WatchLen::B8 => 0b10,
        }
    }
}

/// One installed hardware watchpoint: debug register `slot` (0-3,
/// i.e. DR0-DR3) watching `addr` for `len` bytes on `kind` accesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watchpoint {
    pub slot: usize,
    pub addr: u64,
    pub kind: WatchKind,
    pub len: WatchLen,
}

pub struct Debugger {
    child: Option<Child>,
    /// Main thread id (thread-group leader). Its exit is the terminal
    /// `Exited` report; other tids exiting are consumed silently.
    pid: i32,
    /// Every traced thread by tid. Between public calls all entries
    /// are stopped (stop-the-world model, see module docs).
    threads: BTreeMap<i32, ThreadState>,
    /// Tid register/memory operations act on: the tid of the last
    /// reported stop, or the one chosen with `select_thread`.
    current_tid: i32,
    /// Tids found at a clone/fork event whose initial auto-attach
    /// `SIGSTOP` stop has not been consumed yet. `PTRACE_SETOPTIONS`
    /// is applied at that stop (before it the new tid may not be
    /// ptrace-visible yet - `ESRCH`).
    awaiting_initial_stop: BTreeSet<i32>,
    breakpoints: BTreeMap<u64, Breakpoint>,
    pub load_bias: u64,
    pub exe_path: String,
    pub exited: Option<i32>,
    /// Runtime address of the breakpoint the child is currently stopped
    // on (its byte already restored), so the next resume steps over it.
    hit_breakpoint: Option<u64>,
    /// Breakpoint address being single-stepped over; its step-trap
    /// SIGTRAP (rip - 1 == this address for a 1-byte instruction)
    /// must not be mistaken for a fresh breakpoint hit.
    stepping_over: Option<u64>,
    /// Installed hardware watchpoints by debug-register slot (DR0-DR3).
    watchpoints: [Option<Watchpoint>; 4],
    /// Slot of an execution watchpoint the child is stopped on (the
    /// instruction at its address has not run yet), so the next resume
    /// single-steps over it with the slot disabled. Data watchpoints
    /// stop after the accessing instruction and need no step-over.
    hit_watchpoint: Option<usize>,
    /// Watchpoint slot being single-stepped over; its step-trap
    /// SIGTRAP must not be mistaken for a fresh watchpoint hit.
    stepping_over_watchpoint: Option<usize>,
}

impl Debugger {
    /// Pure rbp-chain step used by `unwind_frames`; delegates to the
    /// free `next_frame` helper so external tests can reach it
    /// through the re-exported `NativeDebugger` type.
    pub fn next_frame(rbp: u64, read: impl Fn(u64) -> Option<u64>) -> Option<(u64, u64)> {
        next_frame(rbp, read)
    }

    /// Spawn `exe` under ptrace and wait for the exec stop.
    /// `expected_base` is the lowest VMA of the executable's segments
    /// from the loader (0 for PIE), used to compute the load bias from
    /// `/proc/<pid>/maps`.
    pub fn launch(
        exe: &std::path::Path,
        args: &[String],
        expected_base: u64,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(exe);
        cmd.args(args);
        unsafe {
            cmd.pre_exec(|| {
                clear_errno();
                let rc = unsafe {
                    ptrace(
                        PTRACE_TRACEME,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if rc == -1 {
                    return Err(io::Error::from_raw_os_error(errno()));
                }
                Ok(())
            });
        }
        let child = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", exe.display()))?;
        let pid = child.id() as i32;
        let mut dbg = Self {
            child: Some(child),
            pid,
            threads: BTreeMap::from([(pid, ThreadState { stopped: true })]),
            current_tid: pid,
            awaiting_initial_stop: BTreeSet::new(),
            breakpoints: BTreeMap::new(),
            load_bias: 0,
            exe_path: exe.to_string_lossy().into_owned(),
            exited: None,
            hit_breakpoint: None,
            stepping_over: None,
            watchpoints: [None; 4],
            hit_watchpoint: None,
            stepping_over_watchpoint: None,
        };
        match dbg.wait_event()? {
            DebugEvent::Stopped { .. } => {}
            DebugEvent::Exited(code) => {
                return Err(format!("child exited ({code}) before exec stop"));
            }
        }
        // Arm clone/fork tracing before the child runs free. The child
        // is stopped at the exec trap here, and `PTRACE_SETOPTIONS`
        // needs no `PTRACE_SEIZE` (unlike `PTRACE_INTERRUPT`).
        dbg.set_trace_options(dbg.pid)?;
        dbg.load_bias = dbg.compute_load_bias(expected_base);
        Ok(dbg)
    }

    /// Attach to the running process `pid` with `PTRACE_ATTACH` and
    /// wait for its initial `SIGSTOP` stop. Only the thread-group
    /// leader (`pid` itself) is attached: pre-existing threads of the
    /// target are not traced, but fork/clone tracing is armed like
    /// `launch`, so threads created after the attach are auto-traced.
    /// `expected_base` has `launch`'s meaning (lowest VMA of the
    /// executable's segments, 0 for PIE); see
    /// `compute_attach_load_bias` for how the bias is derived without
    /// a known exe path (`exe_path` comes from
    /// `/proc/<pid>/exe`).
    pub fn attach(pid: i32, expected_base: u64) -> Result<Self, String> {
        if pid <= 0 {
            return Err(format!("invalid pid {pid}"));
        }
        // Manual call, not `ptrace_call`, so EPERM/EACCES (errno 1/13)
        // can be told apart and reported with the yama hint.
        clear_errno();
        let rc = unsafe {
            ptrace(
                PTRACE_ATTACH,
                pid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == -1 {
            let e = errno();
            let err = io::Error::from_raw_os_error(e);
            if e == 1 || e == 13 {
                return Err(format!(
                    "ptrace attach pid {pid} denied: {err}; check \
                     /proc/sys/kernel/yama/ptrace_scope (yama may forbid \
                     tracing a process that is not a descendant) or \
                     attach as the same user/root"
                ));
            }
            return Err(format!("ptrace attach pid {pid} failed: {err}"));
        }
        let exe_path = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut dbg = Self {
            child: None,
            pid,
            threads: BTreeMap::from([(pid, ThreadState { stopped: true })]),
            current_tid: pid,
            awaiting_initial_stop: BTreeSet::new(),
            breakpoints: BTreeMap::new(),
            load_bias: 0,
            exe_path,
            exited: None,
            hit_breakpoint: None,
            stepping_over: None,
            watchpoints: [None; 4],
            hit_watchpoint: None,
            stepping_over_watchpoint: None,
        };
        // `PTRACE_ATTACH` stops the tracee with SIGSTOP; consume that
        // initial stop like `launch`'s post-exec stop.
        match dbg.wait_event() {
            Ok(DebugEvent::Stopped { .. }) => {}
            Ok(DebugEvent::Exited(code)) => {
                return Err(format!("process {pid} exited ({code}) before attach stop"));
            }
            Err(e) => {
                let _ = ptrace_call(PTRACE_DETACH, pid, 0, 0);
                return Err(e);
            }
        }
        if let Err(e) = dbg.set_trace_options(dbg.pid) {
            let _ = ptrace_call(PTRACE_DETACH, pid, 0, 0);
            return Err(e);
        }
        dbg.load_bias = dbg.compute_attach_load_bias(expected_base);
        Ok(dbg)
    }

    fn compute_load_bias(&self, expected_base: u64) -> u64 {
        let maps = match std::fs::read_to_string(format!("/proc/{}/maps", self.pid)) {
            Ok(m) => m,
            Err(_) => return 0,
        };
        // First mapping of the executable file (offset 0 line).
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue };
            let Some(path) = parts.nth(4) else { continue };
            if path == self.exe_path || path.ends_with(&format!("/{}", file_name(&self.exe_path))) {
                if let Some((start_s, _)) = range.split_once('-') {
                    if let Ok(start) = u64::from_str_radix(start_s, 16) {
                        return start.wrapping_sub(expected_base & !0xfff);
                    }
                }
            }
        }
        0
    }

    /// Load bias of an attached process: from the first `r-xp`
    /// mapping of the executable in `/proc/<pid>/maps` (pathname
    /// equal to `exe_path` or ending in `/<exe file name>`), whose
    /// start minus its file offset is that segment's mapping base.
    /// `bias = (start - offset) - (expected_base & !0xfff)`, the same
    /// derivation as `launch`'s first-mapping bias. Returns 0 when
    /// `exe_path` is unknown (readlink failed), maps cannot be read,
    /// or no such mapping is found.
    fn compute_attach_load_bias(&self, expected_base: u64) -> u64 {
        if self.exe_path.is_empty() {
            return 0;
        }
        let maps = match std::fs::read_to_string(format!("/proc/{}/maps", self.pid)) {
            Ok(m) => m,
            Err(_) => return 0,
        };
        let exe = self
            .exe_path
            .strip_suffix(" (deleted)")
            .unwrap_or(&self.exe_path);
        let exe_suffix = format!("/{}", file_name(exe));
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue };
            let Some(perms) = parts.next() else { continue };
            let Some(offset_s) = parts.next() else {
                continue;
            };
            let Some(path) = parts.nth(2) else { continue };
            if !perms.starts_with("r-x") {
                continue;
            }
            let path = path.strip_suffix(" (deleted)").unwrap_or(path);
            if path != exe && !path.ends_with(&exe_suffix) {
                continue;
            }
            let Some((start_s, _)) = range.split_once('-') else {
                continue;
            };
            let Ok(start) = u64::from_str_radix(start_s, 16) else {
                continue;
            };
            let Ok(offset) = u64::from_str_radix(offset_s, 16) else {
                continue;
            };
            return start
                .wrapping_sub(offset)
                .wrapping_sub(expected_base & !0xfff);
        }
        0
    }

    /// Static (database) address -> runtime address in the child.
    pub fn runtime_addr(&self, static_addr: u64) -> u64 {
        static_addr.wrapping_add(self.load_bias)
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Known thread ids (main tid first only by numeric order - the
    /// map is a `BTreeMap`). After the main tid exits this still lists
    /// any tids not yet reported exited at that point.
    pub fn threads(&self) -> Vec<i32> {
        self.threads.keys().copied().collect()
    }

    /// Tid register/memory operations currently act on.
    pub fn current_tid(&self) -> i32 {
        self.current_tid
    }

    /// Select a stopped thread as the current tid for
    /// register/memory access. Stop events re-select automatically;
    /// this only matters to inspect a frozen non-current thread.
    /// Returns false when `tid` is unknown or not stopped.
    pub fn select_thread(&mut self, tid: i32) -> bool {
        if self.threads.get(&tid).is_some_and(|t| t.stopped) {
            self.current_tid = tid;
            true
        } else {
            false
        }
    }

    pub fn is_exited(&self) -> bool {
        self.exited.is_some()
    }

    fn set_trace_options(&self, tid: i32) -> Result<(), String> {
        ptrace_call(PTRACE_SETOPTIONS, tid, 0, TRACE_OPTIONS as u64)?;
        Ok(())
    }

    fn event_msg(&self, tid: i32) -> Option<i32> {
        let mut msg: c_ulong = 0;
        clear_errno();
        let rc = unsafe {
            ptrace(
                PTRACE_GETEVENTMSG,
                tid,
                std::ptr::null_mut(),
                &mut msg as *mut c_ulong as *mut c_void,
            )
        };
        if rc == -1 && errno() != 0 {
            return None;
        }
        i32::try_from(msg).ok().filter(|t| *t > 0)
    }

    fn note_stopped(&mut self, tid: i32) {
        self.threads
            .entry(tid)
            .and_modify(|t| t.stopped = true)
            .or_insert(ThreadState { stopped: true });
    }

    fn note_discovered(&mut self, tid: i32) {
        // Not stopped yet from the tracer's view: its initial
        // auto-attach SIGSTOP stop is still queued.
        self.threads
            .entry(tid)
            .and_modify(|t| t.stopped = false)
            .or_insert(ThreadState { stopped: false });
        self.awaiting_initial_stop.insert(tid);
    }

    fn forget_thread(&mut self, tid: i32) {
        self.threads.remove(&tid);
        self.awaiting_initial_stop.remove(&tid);
        if self.current_tid == tid {
            self.current_tid = if self.threads.contains_key(&self.pid) {
                self.pid
            } else {
                self.threads.keys().next().copied().unwrap_or(self.pid)
            };
        }
    }

    /// Blocking `waitpid(-1, __WALL)`: the next stop/exit of any traced
    /// thread. Also reaps the main child (the `Child` handle's later
    /// `wait` then just fails and is ignored, as before).
    fn wait_any(&mut self) -> Result<(i32, c_int), String> {
        loop {
            let mut status: c_int = 0;
            clear_errno();
            let rc = unsafe { waitpid(-1, &mut status, __WALL) };
            if rc == -1 {
                let e = errno();
                if e == 4 {
                    // EINTR
                    continue;
                }
                return Err(format!("waitpid(-1): {}", io::Error::from_raw_os_error(e)));
            }
            if rc != 0 {
                return Ok((rc, status));
            }
        }
    }

    fn resume_thread(&mut self, tid: i32, request: c_int) -> Result<(), String> {
        ptrace_call(request, tid, 0, 0)?;
        if let Some(t) = self.threads.get_mut(&tid) {
            t.stopped = false;
        }
        Ok(())
    }

    /// Resume every stopped thread: the current tid with `request`
    /// (`PTRACE_CONT` or `PTRACE_SINGLESTEP`), the rest with
    /// `PTRACE_CONT`. Their stops are re-frozen by `freeze_others`
    /// when the first real stop is reported.
    fn resume_all(&mut self, request: c_int) -> Result<(), String> {
        let acting = self.current_tid;
        let stopped: Vec<i32> = self
            .threads
            .iter()
            .filter(|(_, t)| t.stopped)
            .map(|(tid, _)| *tid)
            .collect();
        if !stopped.contains(&acting) {
            return self.resume_thread(acting, request);
        }
        for tid in stopped {
            let req = if tid == acting { request } else { PTRACE_CONT };
            self.resume_thread(tid, req)?;
        }
        Ok(())
    }

    fn interrupt_thread(&self, tid: i32) {
        // `PTRACE_INTERRUPT` only works on `PTRACE_SEIZE` tracees
        // (ptrace(2)); this backend attached with `PTRACE_TRACEME`,
        // so it fails with EIO here. Issue it anyway (harmless, and
        // right if the attach model ever changes), then fall back to
        // a directed `SIGSTOP`, whose signal-delivery stop the freeze
        // drain consumes like any other stop.
        if ptrace_call(PTRACE_INTERRUPT, tid, 0, 0).is_ok() {
            return;
        }
        unsafe {
            tgkill(self.pid, tid, SIGSTOP);
            if tid != self.pid {
                // A traced fork leader is its own thread-group leader.
                tgkill(tid, tid, SIGSTOP);
            }
        }
    }

    /// Freeze every running thread except `except` (which just
    /// reported the stop being returned). Drains wait events until
    /// each running thread has stopped or exited; clone events met
    /// on the way leave the parent frozen and the new tid pending its
    /// initial stop, which the drain then consumes (applying its
    /// trace options) before returning. Returns `Some(code)` when the
    /// main tid exited while freezing.
    fn freeze_others(&mut self, except: i32) -> Result<Option<i32>, String> {
        let mut main_exit: Option<i32> = None;
        loop {
            let running: Vec<i32> = self
                .threads
                .iter()
                .filter(|(tid, t)| **tid != except && !t.stopped)
                .map(|(tid, _)| *tid)
                .collect();
            if running.is_empty() {
                return Ok(main_exit);
            }
            for tid in &running {
                self.interrupt_thread(*tid);
            }
            let (tid, status) = self.wait_any()?;
            if let Some(code) = terminated_code(status) {
                let is_main = tid == self.pid;
                self.forget_thread(tid);
                if is_main {
                    main_exit = Some(code);
                }
                continue;
            }
            let Some((sig, event)) = stopped_parts(status) else {
                continue;
            };
            self.note_stopped(tid);
            if is_clone_event(event) {
                if let Some(new_tid) = self.event_msg(tid) {
                    self.note_discovered(new_tid);
                }
                // Parent stays frozen; the loop now waits for the new
                // tid's initial stop and freezes it too.
                continue;
            }
            if self.awaiting_initial_stop.remove(&tid) {
                let _ = self.set_trace_options(tid);
            }
            if is_syscall_stop(sig) {
                // Frozen at a syscall-enter/exit stop: leaving the
                // thread stopped is the freeze, so it stays frozen
                // until the next resume like any other stopped
                // thread. (Unreachable while `TRACE_OPTIONS`
                // excludes `PTRACE_O_TRACESYSGOOD`.)
                continue;
            }
            let _ = (sig, event);
        }
    }

    fn wait_event(&mut self) -> Result<DebugEvent, String> {
        self.wait_event_resuming(PTRACE_CONT)
    }

    /// Wait loop whose intermediate clone-event stops resume the
    /// parent with `request` - `PTRACE_SINGLESTEP` when the caller is
    /// single-stepping (stepping over a clone syscall must not lose
    /// the step), `PTRACE_CONT` otherwise. Syscall-enter/exit stops
    /// (not enabled by `TRACE_OPTIONS`) and `SIGCHLD` delivery stops
    /// are likewise consumed internally, never reported as a stop.
    fn wait_event_resuming(&mut self, request: c_int) -> Result<DebugEvent, String> {
        loop {
            let (tid, status) = self.wait_any()?;
            if let Some(code) = terminated_code(status) {
                let is_main = tid == self.pid;
                self.forget_thread(tid);
                if is_main {
                    self.stepping_over = None;
                    self.stepping_over_watchpoint = None;
                    self.exited = Some(code);
                    return Ok(DebugEvent::Exited(code));
                }
                // Non-main thread exit: consumed inside this wait.
                continue;
            }
            let Some((sig, event)) = stopped_parts(status) else {
                continue;
            };
            self.note_stopped(tid);
            if is_clone_event(event) {
                if let Some(new_tid) = self.event_msg(tid) {
                    self.note_discovered(new_tid);
                }
                // Resume the parent (suppressing the event SIGTRAP)
                // and keep waiting; the new thread's initial stop is
                // handled below when it arrives.
                let _ = self.resume_thread(tid, request);
                continue;
            }
            if self.awaiting_initial_stop.remove(&tid) {
                // Stopped at last: trace options can be set reliably
                // now (at the clone event the tid may still be ESRCH).
                let _ = self.set_trace_options(tid);
                if sig == SIGSTOP {
                    let _ = self.resume_thread(tid, PTRACE_CONT);
                    continue;
                }
                // First stop was a real one (e.g. exec trap): fall through.
            }
            if event == PTRACE_EVENT_STOP {
                // Interrupt stop not consumed by a freeze drain (the
                // drain handles its own): resume and keep waiting for
                // a real stop rather than reporting this as one.
                let _ = self.resume_thread(tid, request);
                continue;
            }
            if is_syscall_stop(sig) {
                // Syscall-enter/exit stop, consumed internally like
                // the clone events above instead of being reported
                // as a spurious stop at the syscall instruction
                // (which would also clear the step-over state below).
                // `TRACE_OPTIONS` excludes `PTRACE_O_TRACESYSGOOD`
                // and no `PTRACE_SYSCALL` request is issued, so this
                // should not arrive. An entry stop resumes with
                // `PTRACE_CONT` so the syscall runs to its exit
                // stop; an exit stop resumes with the caller's
                // request, so a pending single-step still steps the
                // next instruction instead of being lost.
                let resume_request = if self.event_msg(tid) == Some(PTRACE_EVENTMSG_SYSCALL_ENTRY) {
                    PTRACE_CONT
                } else {
                    request
                };
                let _ = self.resume_thread(tid, resume_request);
                continue;
            }
            if sig == SIGCHLD {
                // `SIGCHLD` from a traced fork child's exit: consumed
                // silently like the stops above, never reported. The
                // child's own exit is handled by the terminated-code
                // path; this delivery stop on the parent must not
                // surface as a spurious stop (resume suppresses it).
                let _ = self.resume_thread(tid, request);
                continue;
            }
            // Real stop attributed to `tid`: select it, freeze the
            // rest stop-the-world style, then classify as before.
            self.current_tid = tid;
            self.hit_breakpoint = None;
            self.hit_watchpoint = None;
            if let Some(code) = self.freeze_others(tid)? {
                self.stepping_over = None;
                self.stepping_over_watchpoint = None;
                self.exited = Some(code);
                return Ok(DebugEvent::Exited(code));
            }
            self.current_tid = tid;
            {
                let regs = self.registers().ok();
                if sig == SIGTRAP {
                    if let Some(regs) = regs {
                        let at = regs.rip.wrapping_sub(1);
                        if self.stepping_over == Some(at) {
                            self.stepping_over = None;
                            if self.breakpoints.contains_key(&at) {
                                self.insert_byte(at);
                                if let Some(bp) = self.breakpoints.get_mut(&at) {
                                    bp.inserted = true;
                                }
                            }
                            return Ok(DebugEvent::Stopped {
                                reason: "stepped over breakpoint".to_string(),
                            });
                        }
                        if let Some(slot) = self.stepping_over_watchpoint {
                            self.stepping_over_watchpoint = None;
                            let _ = self.poke_user(USER_DR6_OFFSET, 0);
                            return Ok(DebugEvent::Stopped {
                                reason: format!("stepped over watchpoint slot {slot}"),
                            });
                        }
                        // Hardware watchpoint hit: DR6 B0-B3 name the
                        // firing slot(s); BD (bit 15) / BS (bit 14,
                        // single-step) alone are not watchpoint hits.
                        // An execution watchpoint stops before the
                        // instruction (rip == its address, not yet run);
                        // a data watchpoint stops after the accessing
                        // instruction, so rip is already past it and
                        // usually != the watched address. The lowest
                        // firing slot is reported and DR6 is cleared so
                        // the next stop is not misattributed.
                        if let Ok(dr6) = self.peek_user(USER_DR6_OFFSET) {
                            if dr6 & 0xf != 0 {
                                let hit = (0..4usize).find(|&slot| {
                                    dr6 & (1 << slot) != 0 && self.watchpoints[slot].is_some()
                                });
                                if let Some(slot) = hit {
                                    let wp = self.watchpoints[slot].expect("checked above");
                                    let _ = self.poke_user(USER_DR6_OFFSET, 0);
                                    if wp.kind == WatchKind::Exec {
                                        self.hit_watchpoint = Some(slot);
                                    }
                                    return Ok(DebugEvent::Stopped {
                                        reason: format!(
                                            "watchpoint hit slot {slot} addr 0x{:X} kind {:?} len {:?} rip 0x{:X}",
                                            wp.addr, wp.kind, wp.len, regs.rip
                                        ),
                                    });
                                }
                            }
                        }
                        if let Some(original) = self.breakpoints.get(&at).map(|bp| bp.original) {
                            let condition = self
                                .breakpoints
                                .get(&at)
                                .and_then(|bp| bp.condition.clone());
                            // int3 hit: restore byte, back RIP up.
                            self.restore_byte(at, original);
                            if let Some(bp) = self.breakpoints.get_mut(&at) {
                                bp.inserted = false;
                            }
                            let _ = self.set_register_value("rip", at);
                            self.hit_breakpoint = Some(at);
                            if let Some(condition) = condition {
                                let mut eval_regs = regs;
                                eval_regs.rip = at;
                                if !condition.evaluate(&eval_regs) {
                                    if request == PTRACE_SINGLESTEP {
                                        if self.step_over_hit_breakpoint() {
                                            return Ok(DebugEvent::Stopped {
                                                reason: "stepped over breakpoint".to_string(),
                                            });
                                        }
                                    } else if self.step_over_hit_breakpoint() {
                                        if let Some(code) = self.exited {
                                            return Ok(DebugEvent::Exited(code));
                                        }
                                        self.resume_all(PTRACE_CONT)?;
                                        continue;
                                    }
                                }
                            }
                            return Ok(DebugEvent::Stopped {
                                reason: format!("breakpoint at 0x{at:X}"),
                            });
                        }
                    }
                    self.stepping_over = None;
                    self.stepping_over_watchpoint = None;
                    return Ok(DebugEvent::Stopped {
                        reason: "SIGTRAP".to_string(),
                    });
                }
                self.stepping_over = None;
                self.stepping_over_watchpoint = None;
                return Ok(DebugEvent::Stopped {
                    reason: format!("signal {}", signal_name(sig)),
                });
            }
        }
    }

    fn restore_byte(&self, addr: u64, original: u8) {
        if let Ok(word) = self.peek_word(addr) {
            let mut bytes = word.to_le_bytes();
            bytes[0] = original;
            let _ = ptrace_call(
                PTRACE_POKETEXT,
                self.current_tid,
                addr,
                u64::from_le_bytes(bytes),
            );
        }
    }

    fn insert_byte(&self, addr: u64) {
        if let Ok(word) = self.peek_word(addr) {
            let mut bytes = word.to_le_bytes();
            bytes[0] = 0xcc;
            let _ = ptrace_call(
                PTRACE_POKETEXT,
                self.current_tid,
                addr,
                u64::from_le_bytes(bytes),
            );
        }
    }

    /// If stopped on a hit breakpoint, single-step over its original
    /// instruction and reinsert the byte. Returns true when it stepped.
    fn step_over_hit_breakpoint(&mut self) -> bool {
        let Some(at) = self.hit_breakpoint.take() else {
            return false;
        };
        self.stepping_over = Some(at);
        let _ = self.resume_thread(self.current_tid, PTRACE_SINGLESTEP);
        match self.wait_event_resuming(PTRACE_SINGLESTEP) {
            Ok(_) => {}
            Err(_) => {
                self.stepping_over = None;
                return false;
            }
        }
        self.insert_byte(at);
        if let Some(bp) = self.breakpoints.get_mut(&at) {
            bp.inserted = true;
        }
        true
    }

    /// If stopped on a hit execution watchpoint (rip at its address,
    /// instruction not yet run), disable the slot, single-step over
    /// the instruction and re-enable the slot. Data-watchpoint hits
    /// stop after the accessing instruction, so they never set
    /// `hit_watchpoint` and resume directly. Returns true when it
    /// stepped.
    fn step_over_hit_watchpoint(&mut self) -> bool {
        let Some(slot) = self.hit_watchpoint.take() else {
            return false;
        };
        if self.watchpoints[slot].is_none() {
            return false;
        }
        let enable_mask = 0b11u64 << (slot * 2);
        self.stepping_over_watchpoint = Some(slot);
        if let Ok(dr7) = self.peek_user(USER_DR7_OFFSET) {
            let _ = self.poke_user(USER_DR7_OFFSET, dr7 & !enable_mask);
        }
        let _ = self.resume_thread(self.current_tid, PTRACE_SINGLESTEP);
        match self.wait_event_resuming(PTRACE_SINGLESTEP) {
            Ok(_) => {}
            Err(_) => {
                self.stepping_over_watchpoint = None;
            }
        }
        if self.exited.is_none() {
            if let Ok(dr7) = self.peek_user(USER_DR7_OFFSET) {
                let _ = self.poke_user(USER_DR7_OFFSET, dr7 | enable_mask);
            }
        }
        true
    }

    pub fn continue_(&mut self) -> Result<DebugEvent, String> {
        if self.step_over_hit_breakpoint() {
            // That step was the resume past the breakpoint; continue now.
        }
        let _ = self.step_over_hit_watchpoint();
        self.resume_all(PTRACE_CONT)?;
        self.wait_event()
    }

    pub fn step_into(&mut self) -> Result<DebugEvent, String> {
        if self.step_over_hit_breakpoint() {
            // Stopped after executing the breakpoint's instruction:
            // that is the step.
            return Ok(DebugEvent::Stopped {
                reason: "stepped over breakpoint".to_string(),
            });
        }
        if self.step_over_hit_watchpoint() {
            // Stopped after executing the watchpoint's instruction:
            // that is the step.
            return Ok(DebugEvent::Stopped {
                reason: "stepped over watchpoint".to_string(),
            });
        }
        self.resume_all(PTRACE_SINGLESTEP)?;
        self.wait_event_resuming(PTRACE_SINGLESTEP)
    }

    /// Step over the instruction at `rip` without entering it: a
    /// `call` gets a temporary breakpoint after it, a `syscall`
    /// (no userspace callee to enter) and everything else fall back
    /// to `step_into`, which single-steps the one instruction - for
    /// a syscall the kernel runs it to completion and the step trap
    /// stops at the next instruction (or the exit is reported).
    pub fn step_over(&mut self) -> Result<DebugEvent, String> {
        let regs = self.registers()?;
        let rip = regs.rip;
        let code = self.read_memory(rip, 16).unwrap_or_default();
        let decoded = crate::isa::x86_64::decode(&code, rip);
        if let Some(d) = decoded {
            if d.kind == crate::model::InstrKind::Call {
                let after = rip + d.len as u64;
                self.set_temp_breakpoint(after);
                let ev = self.continue_();
                self.remove_temp_breakpoint(after);
                return ev;
            }
            if d.mnemonic == "syscall" {
                return self.step_into();
            }
        }
        self.step_into()
    }

    pub fn step_out(&mut self) -> Result<DebugEvent, String> {
        let regs = self.registers()?;
        let ret = self.read_memory(regs.rsp, 8).unwrap_or_default();
        if ret.len() == 8 {
            let addr = u64::from_le_bytes(ret.try_into().unwrap());
            self.set_temp_breakpoint(addr);
            let ev = self.continue_();
            self.remove_temp_breakpoint(addr);
            return ev;
        }
        self.step_into()
    }

    fn set_temp_breakpoint(&mut self, runtime_addr: u64) {
        if self.breakpoints.contains_key(&runtime_addr) {
            return;
        }
        match self.peek_word(runtime_addr) {
            Ok(word) => {
                let original = word.to_le_bytes()[0];
                self.insert_byte(runtime_addr);
                self.breakpoints.insert(
                    runtime_addr,
                    Breakpoint {
                        original,
                        inserted: true,
                        temporary: true,
                        condition: None,
                    },
                );
            }
            Err(_) => {}
        }
    }

    fn remove_temp_breakpoint(&mut self, runtime_addr: u64) {
        if let Some(bp) = self.breakpoints.get(&runtime_addr) {
            if bp.temporary {
                if bp.inserted {
                    self.restore_byte(runtime_addr, bp.original);
                }
                self.breakpoints.remove(&runtime_addr);
            }
        }
    }

    pub fn set_breakpoint(&mut self, runtime_addr: u64) -> Result<(), String> {
        if self.breakpoints.contains_key(&runtime_addr) {
            return Ok(());
        }
        let word = self.peek_word(runtime_addr)?;
        let original = word.to_le_bytes()[0];
        self.insert_byte(runtime_addr);
        self.breakpoints.insert(
            runtime_addr,
            Breakpoint {
                original,
                inserted: true,
                temporary: false,
                condition: None,
            },
        );
        Ok(())
    }

    /// Install or update a software breakpoint at `runtime_addr`. When
    /// `condition` is present it is evaluated on each hit with the
    /// current registers (`rip` backed up to the breakpoint); a false
    /// condition executes the original instruction and resumes without
    /// reporting a stop.
    pub fn set_breakpoint_with_condition(
        &mut self,
        runtime_addr: u64,
        condition: Option<super::BreakpointCondition>,
    ) -> Result<(), String> {
        if let Some(bp) = self.breakpoints.get_mut(&runtime_addr) {
            if !bp.temporary {
                bp.condition = condition;
            }
            return Ok(());
        }
        let word = self.peek_word(runtime_addr)?;
        let original = word.to_le_bytes()[0];
        self.insert_byte(runtime_addr);
        self.breakpoints.insert(
            runtime_addr,
            Breakpoint {
                original,
                inserted: true,
                temporary: false,
                condition,
            },
        );
        Ok(())
    }

    pub fn remove_breakpoint(&mut self, runtime_addr: u64) -> Result<(), String> {
        if let Some(bp) = self.breakpoints.remove(&runtime_addr) {
            if bp.inserted {
                self.restore_byte(runtime_addr, bp.original);
            }
        }
        Ok(())
    }

    pub fn toggle_breakpoint(&mut self, runtime_addr: u64) -> Result<bool, String> {
        if self.breakpoints.contains_key(&runtime_addr) {
            self.remove_breakpoint(runtime_addr)?;
            Ok(false)
        } else {
            self.set_breakpoint(runtime_addr)?;
            Ok(true)
        }
    }

    pub fn breakpoints(&self) -> Vec<u64> {
        self.breakpoints
            .iter()
            .filter(|(_, bp)| !bp.temporary)
            .map(|(a, _)| *a)
            .collect()
    }

    // Value constructors for the watchpoint enums. The enums live in
    // this (private, per-OS) backend module, which `debugger.rs` does
    // not re-export, so callers reaching the backend through the
    // `NativeDebugger` alias get the values from here instead of
    // naming the types.
    pub const WATCH_EXEC: WatchKind = WatchKind::Exec;
    pub const WATCH_READ: WatchKind = WatchKind::Read;
    pub const WATCH_WRITE: WatchKind = WatchKind::Write;
    pub const WATCH_READ_WRITE: WatchKind = WatchKind::ReadWrite;
    pub const WATCH_LEN_1: WatchLen = WatchLen::B1;
    pub const WATCH_LEN_2: WatchLen = WatchLen::B2;
    pub const WATCH_LEN_4: WatchLen = WatchLen::B4;
    pub const WATCH_LEN_8: WatchLen = WatchLen::B8;

    fn peek_user(&self, offset: u64) -> Result<u64, String> {
        ptrace_call(PTRACE_PEEKUSER, self.current_tid, offset, 0).map(|v| v as u64)
    }

    fn poke_user(&self, offset: u64, value: u64) -> Result<(), String> {
        ptrace_call(PTRACE_POKEUSER, self.current_tid, offset, value)?;
        Ok(())
    }

    /// Install a hardware watchpoint on the runtime address `addr`
    /// (convert with `runtime_addr` first for static addresses) in
    /// the lowest free DR0-DR3 slot and return that slot. The child
    /// must be stopped (after `launch`, or on a breakpoint/watchpoint
    /// stop); the watchpoint applies to the current thread
    /// (`current_tid`), like every other operation here.
    ///
    /// Semantics: an `Exec` watchpoint stops before the instruction
    /// at `addr` runs (rip == `addr` at the stop) and must use
    /// `WatchLen::B1`; resuming single-steps over that instruction
    /// with the slot disabled, then re-enables it. A data watchpoint
    /// (`Read`/`Write`/`ReadWrite`) stops after the accessing
    /// instruction completes, so rip is already past it (usually
    /// != `addr`) and resuming just continues. `Read` encodes as
    /// DR7 R/W = 11 (read-or-write): x86 has no read-only mode, so it
    /// also fires on writes.
    ///
    /// `addr` must be aligned to `len` (hardware matching is aligned)
    /// and an execution watchpoint must have length 1. Fails when the
    /// child has exited, the combination is invalid, or all four
    /// slots are in use.
    pub fn set_watchpoint(
        &mut self,
        addr: u64,
        kind: WatchKind,
        len: WatchLen,
    ) -> Result<usize, String> {
        if self.exited.is_some() {
            return Err("child exited".to_string());
        }
        if kind == WatchKind::Exec && len != WatchLen::B1 {
            return Err("execution watchpoint length must be 1 byte".to_string());
        }
        if addr % len.bytes() != 0 {
            return Err(format!(
                "watchpoint address 0x{addr:X} not aligned to {} bytes",
                len.bytes()
            ));
        }
        let Some(slot) = self.watchpoints.iter().position(|w| w.is_none()) else {
            return Err("all hardware watchpoint slots (DR0-DR3) in use".to_string());
        };
        // Address first, then the DR7 enable/RW/LEN bits (read-modify-
        // write, exact-match LE/GE cleared), so the slot never fires
        // with a stale address or half-written encoding.
        self.poke_user(debugreg_offset(slot), addr)?;
        let dr7 = match self.peek_user(USER_DR7_OFFSET) {
            Ok(dr7) => dr7,
            Err(e) => {
                let _ = self.poke_user(debugreg_offset(slot), 0);
                return Err(e);
            }
        };
        let slot_bits = (0b11 << (slot * 2))
            | (kind.dr7_rw_bits() << (16 + slot * 4))
            | (len.dr7_len_bits() << (18 + slot * 4));
        let new_dr7 = (dr7 & !(dr7_slot_mask(slot) | DR7_LE_GE_MASK)) | slot_bits;
        if let Err(e) = self.poke_user(USER_DR7_OFFSET, new_dr7) {
            let _ = self.poke_user(debugreg_offset(slot), 0);
            return Err(e);
        }
        self.watchpoints[slot] = Some(Watchpoint {
            slot,
            addr,
            kind,
            len,
        });
        Ok(slot)
    }

    /// Remove the watchpoint in `slot` (0-3): clears its DR7 enable
    /// and R/W/LEN fields and zeroes its DR register. Tolerated after
    /// the child exited (the slot is simply forgotten).
    pub fn remove_watchpoint(&mut self, slot: usize) -> Result<(), String> {
        if slot >= 4 {
            return Err(format!("watchpoint slot {slot} out of range (0..3)"));
        }
        if self.watchpoints[slot].is_none() {
            return Err(format!("no watchpoint in slot {slot}"));
        }
        self.watchpoints[slot] = None;
        if self.hit_watchpoint == Some(slot) {
            self.hit_watchpoint = None;
        }
        if self.exited.is_some() {
            return Ok(());
        }
        let dr7 = self.peek_user(USER_DR7_OFFSET)?;
        self.poke_user(USER_DR7_OFFSET, dr7 & !dr7_slot_mask(slot))?;
        self.poke_user(debugreg_offset(slot), 0)?;
        Ok(())
    }

    /// Installed hardware watchpoints, lowest slot first.
    pub fn watchpoints(&self) -> Vec<Watchpoint> {
        self.watchpoints.iter().filter_map(|w| *w).collect()
    }

    pub fn registers(&self) -> Result<Registers, String> {
        let mut regs = UserRegs::default();
        clear_errno();
        let rc = unsafe {
            ptrace(
                PTRACE_GETREGS,
                self.current_tid,
                std::ptr::null_mut(),
                &mut regs as *mut UserRegs as *mut c_void,
            )
        };
        if rc == -1 && errno() != 0 {
            return Err(format!(
                "GETREGS: {}",
                io::Error::from_raw_os_error(errno())
            ));
        }
        Ok(Registers {
            rax: regs.rax,
            rbx: regs.rbx,
            rcx: regs.rcx,
            rdx: regs.rdx,
            rsi: regs.rsi,
            rdi: regs.rdi,
            rbp: regs.rbp,
            rsp: regs.rsp,
            r8: regs.r8,
            r9: regs.r9,
            r10: regs.r10,
            r11: regs.r11,
            r12: regs.r12,
            r13: regs.r13,
            r14: regs.r14,
            r15: regs.r15,
            rip: regs.rip,
            eflags: regs.eflags,
        })
    }

    fn write_registers(&self, regs: &Registers) -> Result<(), String> {
        let mut ur = UserRegs::default();
        // GETREGS first so untouched fields (cs, ss, bases) survive.
        let _ = self.registers_raw(&mut ur);
        ur.rax = regs.rax;
        ur.rbx = regs.rbx;
        ur.rcx = regs.rcx;
        ur.rdx = regs.rdx;
        ur.rsi = regs.rsi;
        ur.rdi = regs.rdi;
        ur.rbp = regs.rbp;
        ur.rsp = regs.rsp;
        ur.r8 = regs.r8;
        ur.r9 = regs.r9;
        ur.r10 = regs.r10;
        ur.r11 = regs.r11;
        ur.r12 = regs.r12;
        ur.r13 = regs.r13;
        ur.r14 = regs.r14;
        ur.r15 = regs.r15;
        ur.rip = regs.rip;
        ur.eflags = regs.eflags;
        ptrace_call(
            PTRACE_SETREGS,
            self.current_tid,
            0,
            &ur as *const UserRegs as u64,
        )?;
        Ok(())
    }

    fn registers_raw(&self, ur: &mut UserRegs) -> Result<(), String> {
        clear_errno();
        let rc = unsafe {
            ptrace(
                PTRACE_GETREGS,
                self.current_tid,
                std::ptr::null_mut(),
                ur as *mut UserRegs as *mut c_void,
            )
        };
        if rc == -1 && errno() != 0 {
            return Err("GETREGS failed".to_string());
        }
        Ok(())
    }

    pub fn set_register(&mut self, name: &str, value: u64) -> Result<(), String> {
        let mut regs = self.registers()?;
        if !regs.set(name, value) {
            return Err(format!("unknown register {name}"));
        }
        self.write_registers(&regs)
    }

    fn set_register_value(&self, name: &str, value: u64) -> Result<(), String> {
        let mut regs = self.registers()?;
        if !regs.set(name, value) {
            return Err(format!("unknown register {name}"));
        }
        self.write_registers(&regs)
    }

    fn peek_word(&self, addr: u64) -> Result<u64, String> {
        clear_errno();
        let rc = unsafe {
            ptrace(
                PTRACE_PEEKDATA,
                self.current_tid,
                addr as *mut c_void,
                std::ptr::null_mut(),
            )
        };
        if rc == -1 && errno() != 0 {
            return Err(format!(
                "peek 0x{addr:X}: {}",
                io::Error::from_raw_os_error(errno())
            ));
        }
        Ok(rc as u64)
    }

    pub fn read_memory(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(len);
        let mut done = 0usize;
        while done < len {
            let at = addr + done as u64;
            let word = self.peek_word(at)?;
            let bytes = word.to_le_bytes();
            let take = (len - done).min(8);
            out.extend_from_slice(&bytes[..take]);
            done += take;
        }
        Ok(out)
    }

    /// Stack qwords starting at RSP: (address, value) pairs.
    pub fn stack(&self, count: usize) -> Vec<(u64, u64)> {
        let Ok(regs) = self.registers() else {
            return Vec::new();
        };
        match self.read_memory(regs.rsp, count * 8) {
            Ok(bytes) => bytes
                .chunks_exact(8)
                .enumerate()
                .map(|(i, c)| {
                    (
                        regs.rsp + (i as u64) * 8,
                        u64::from_le_bytes(c.try_into().unwrap()),
                    )
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Best-effort frame-pointer unwinding from the current
    /// registers: frame 0 is the live `rip`/`rsp`/`rbp`; each
    /// following frame is the caller reached via the saved
    /// rbp/return address at `[rbp]`/`[rbp + 8]`, with
    /// `rsp = rbp + 16` for the `ret`. Stops at `max_frames`
    /// frames (clamped to `MAX_STACK_FRAMES`), a zero or
    /// non-increasing rbp, or a failed memory read. `func_addr` is
    /// always `None`. Empty when the child cannot be inspected or
    /// `max_frames == 0`. The wrapper's `call_stack_with` adds CFA
    /// rules when a database is available.
    pub fn unwind_frames(&self, max_frames: usize) -> Vec<FrameInfo> {
        if max_frames == 0 {
            return Vec::new();
        }
        let Ok(regs) = self.registers() else {
            return Vec::new();
        };
        super::unwind_stack_frames(
            &regs,
            max_frames,
            |addr| self.peek_word(addr).ok(),
            |_| None,
        )
    }

    pub fn detach(&mut self) {
        if self.exited.is_none() {
            // Clear hardware watchpoints before releasing the child:
            // DR7 = 0 disables every slot, then each used DR is zeroed.
            if self.watchpoints.iter().any(|w| w.is_some()) {
                let _ = self.poke_user(USER_DR7_OFFSET, 0);
                for slot in 0..4 {
                    if self.watchpoints[slot].is_some() {
                        let _ = self.poke_user(debugreg_offset(slot), 0);
                    }
                }
                self.watchpoints = [None; 4];
                self.hit_watchpoint = None;
                self.stepping_over_watchpoint = None;
            }
        }
        // Detach every known thread, including tids still listed
        // after a main-tid exit report; dead tids fail silently.
        let tids: Vec<i32> = self.threads.keys().copied().collect();
        for tid in tids {
            let _ = ptrace_call(PTRACE_DETACH, tid, 0, 0);
        }
        self.threads.clear();
        self.awaiting_initial_stop.clear();
        self.current_tid = self.pid;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Debugger {
    fn drop(&mut self) {
        if self.child.is_some() && self.exited.is_none() {
            unsafe {
                kill(self.pid, SIGKILL);
                // Traced fork leaders are separate thread groups.
                for tid in self.threads.keys().copied().collect::<Vec<_>>() {
                    if tid != self.pid {
                        kill(tid, SIGKILL);
                    }
                }
            }
            // Reap best-effort.
            let mut status: c_int = 0;
            unsafe {
                waitpid(self.pid, &mut status, 0);
            }
        } else if self.child.is_none() && self.exited.is_none() {
            // Attached (not spawned) tracee: release it instead of
            // killing it. An explicit `detach()` already cleared the
            // thread map, so this is a no-op in that case.
            for tid in self.threads.keys().copied().collect::<Vec<_>>() {
                let _ = ptrace_call(PTRACE_DETACH, tid, 0, 0);
            }
            self.threads.clear();
        }
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Exit code of a terminated wait status: exit status for a normal
/// exit, `-signo` for death by signal (core-dump bit masked out).
fn terminated_code(status: c_int) -> Option<i32> {
    let low = status & 0x7f;
    if low == 0 {
        Some((status >> 8) & 0xff)
    } else if low != 0x7f {
        Some(-low)
    } else {
        None
    }
}

/// `(stopsig, ptrace event)` of a stopped wait status.
fn stopped_parts(status: c_int) -> Option<(i32, i32)> {
    if (status & 0x7f) == 0x7f {
        Some(((status >> 8) & 0xff, (status >> 16) & 0xffff))
    } else {
        None
    }
}

fn is_clone_event(event: i32) -> bool {
    matches!(
        event,
        PTRACE_EVENT_FORK | PTRACE_EVENT_VFORK | PTRACE_EVENT_CLONE
    )
}

fn is_syscall_stop(sig: i32) -> bool {
    sig == SIGTRAP_SYSCALL_STOP
}

fn signal_name(sig: i32) -> String {
    let name = match sig {
        5 => "TRAP",
        11 => "SEGV",
        6 => "ABRT",
        8 => "FPE",
        4 => "ILL",
        2 => "INT",
        15 => "TERM",
        _ => return format!("{sig}"),
    };
    name.to_string()
}

/// Headless session used by `--debug-run`: launch, break at each given
/// static address (or the entry point), continue, step once, print
/// registers+stack, then run to exit. Returns the transcript lines.
pub fn headless_session(
    exe: &std::path::Path,
    expected_base: u64,
    static_breakpoints: &[u64],
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let symbol_db = super::symbol_db_for_exe(exe);
    let mut dbg = Debugger::launch(exe, &[], expected_base)?;
    lines.push(format!(
        "[debug] launched pid {} bias 0x{:X}",
        dbg.pid(),
        dbg.load_bias
    ));
    for &addr in static_breakpoints {
        let rt = dbg.runtime_addr(addr);
        match dbg.set_breakpoint(rt) {
            Ok(()) => lines.push(format!(
                "[debug] breakpoint at 0x{addr:X} (runtime 0x{rt:X})"
            )),
            Err(e) => lines.push(format!("[debug] breakpoint failed: {e}")),
        }
    }
    lines.push(format!("[debug] continue -> {:?}", dbg.continue_()?));
    if !dbg.is_exited() {
        match dbg.registers() {
            Ok(regs) => {
                lines.push(format!(
                    "[debug] stopped rip=0x{:X} rsp=0x{:X} rbp=0x{:X} rax=0x{:X}",
                    regs.rip, regs.rsp, regs.rbp, regs.rax
                ));
                for name in Registers::NAMES {
                    let val = regs.get(name).unwrap_or(0);
                    lines.push(format!("[reg] {name} = 0x{val:016X}"));
                }
                lines.push("[stack]".to_string());
                for (addr, val) in dbg.stack(8) {
                    lines.push(format!("[stack] 0x{addr:X}: 0x{val:016X}"));
                }
                let bias = dbg.load_bias;
                let frames = super::call_stack_entries(
                    &regs,
                    32,
                    |addr| {
                        dbg.read_memory(addr, 8).ok().and_then(|bytes| {
                            let bytes: [u8; 8] = bytes.try_into().ok()?;
                            Some(u64::from_le_bytes(bytes))
                        })
                    },
                    |pc| {
                        symbol_db
                            .as_ref()
                            .and_then(|db| super::dwarf_cfa_rule_at(db, pc, bias))
                    },
                    |pc| {
                        let db = symbol_db.as_ref()?;
                        let static_pc = pc.wrapping_sub(bias);
                        db.function_index_at(static_pc)
                            .map(|idx| db.functions[idx].name.clone())
                    },
                );
                lines.extend(super::format_call_stack_lines(&frames));
            }
            Err(e) => lines.push(format!("[debug] registers failed: {e}")),
        }
        lines.push(format!("[debug] step into -> {:?}", dbg.step_into()?));
        let mut stops = 0usize;
        loop {
            match dbg.continue_()? {
                DebugEvent::Exited(code) => {
                    lines.push(format!("[debug] exited {code}"));
                    break;
                }
                DebugEvent::Stopped { reason } => {
                    lines.push(format!("[debug] stopped: {reason}"));
                    stops += 1;
                    if stops >= 1000 {
                        lines.push("[debug] stop limit (1000) reached; giving up".to_string());
                        break;
                    }
                }
            }
        }
    } else {
        lines.push("[debug] already exited".to_string());
    }
    Ok(lines)
}
