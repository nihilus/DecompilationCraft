//! Windows native debugger backend for x86-64 PE children: spawn under
//! the Win32 Debug API (`CreateProcessW` with `DEBUG_ONLY_THIS_PROCESS`),
//! software breakpoints (`int3` patching with
//! `ReadProcessMemory`/`WriteProcessMemory`), continue, single-step
//! (EFlags TF), step-over (temp breakpoint after a call), step-out
//! (temp breakpoint at the return address), `CONTEXT` register access,
//! stack/memory reads and frame-pointer stack unwinding.
//!
//! Waits are blocking until a debug event arrives, and a stop returned
//! to callers stays pending (not yet continued) so registers and memory
//! can be inspected; the next resume continues that event.
//!
//! `attach` by pid reuses the same event loop on a pre-existing
//! process (`DebugActiveProcess`): the attach event stream
//! (create-process/thread, load-dll) is consumed the way `launch`'s
//! is, and the initial breakpoint stops the main thread mid-execution.
//! Unlike a launched child, an attached target is released by
//! `detach`/drop, never terminated (see `attach`).
//!
//! This file is included only on `target_os = "windows"` (see
//! `debugger.rs`); the externs below link against kernel32, which the
//! standard library already links on Windows.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::io;
use std::path::Path;

type Handle = *mut c_void;
type Bool = i32;
type Dword = u32;

const DWORD_INFINITE: Dword = 0xFFFF_FFFF;
const DEBUG_ONLY_THIS_PROCESS: Dword = 0x0000_0002;

const DBG_CONTINUE: Dword = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: Dword = 0x8001_0001;

const EXCEPTION_DEBUG_EVENT: Dword = 1;
const CREATE_THREAD_DEBUG_EVENT: Dword = 2;
const CREATE_PROCESS_DEBUG_EVENT: Dword = 3;
const EXIT_THREAD_DEBUG_EVENT: Dword = 4;
const EXIT_PROCESS_DEBUG_EVENT: Dword = 5;
const LOAD_DLL_DEBUG_EVENT: Dword = 6;
const OUTPUT_DEBUG_STRING_EVENT: Dword = 8;

/// Cap on bytes read for one `OutputDebugString` event.
const MAX_OUTPUT_DEBUG_STRING_BYTES: usize = 64 * 1024;

const EXCEPTION_BREAKPOINT_CODE: u32 = 0x8000_0003;
const EXCEPTION_SINGLE_STEP_CODE: u32 = 0x8000_0004;

const THREAD_GET_CONTEXT: Dword = 0x0008;
const THREAD_SET_CONTEXT: Dword = 0x0010;
const THREAD_SUSPEND_RESUME: Dword = 0x0002;
const THREAD_QUERY_INFORMATION: Dword = 0x0040;
const THREAD_ACCESS: Dword =
    THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION;

/// `OpenProcess` rights this backend needs on an attached target:
/// read/write memory, the VM operation behind `VirtualProtectEx`/
/// `FlushInstructionCache`, and image-name query. (winnt.h.)
const PROCESS_VM_OPERATION: Dword = 0x0008;
const PROCESS_VM_READ: Dword = 0x0010;
const PROCESS_VM_WRITE: Dword = 0x0020;
const PROCESS_QUERY_INFORMATION: Dword = 0x0400;
const PROCESS_ACCESS: Dword =
    PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION;

const ERROR_ACCESS_DENIED: Dword = 5;
const ERROR_INVALID_PARAMETER: Dword = 87;
const ERROR_DEBUG_ATTACH_FAILED: Dword = 590;

/// `CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_SEGMENTS` subset plus
/// `CONTEXT_INTEGER | CONTEXT_SEGMENTS`, i.e. the full control +
/// integer + segments state `GetThreadContext`/`SetThreadContext`
/// need here: `CONTEXT_FULL = 0x100000 | 0x1 | 0x4 | 0x2 = 0x100007`.
const CONTEXT_FULL: Dword = 0x0010_0007;

const PAGE_EXECUTE_READWRITE: Dword = 0x40;

/// Trap flag in EFLAGS: makes the CPU raise a single-step exception
/// after the next instruction.
const EFLAGS_TF: u64 = 0x100;

// Field offsets inside the AMD64 `CONTEXT` (1232 bytes). Only the
// fields this backend touches are named; the floating-point/vector
// tail is left as opaque bytes sized to the full struct.
const CTX_FLAGS: usize = 48;
const CTX_EFLAGS: usize = 68;
const CTX_RAX: usize = 120;
const CTX_RCX: usize = 128;
const CTX_RDX: usize = 136;
const CTX_RBX: usize = 144;
const CTX_RSP: usize = 152;
const CTX_RBP: usize = 160;
const CTX_RSI: usize = 168;
const CTX_RDI: usize = 176;
const CTX_R8: usize = 184;
const CTX_R9: usize = 192;
const CTX_R10: usize = 200;
const CTX_R11: usize = 208;
const CTX_R12: usize = 216;
const CTX_R13: usize = 224;
const CTX_R14: usize = 232;
const CTX_R15: usize = 240;
const CTX_RIP: usize = 248;
const CONTEXT_SIZE: usize = 1232;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct ContextBuf {
    bytes: [u8; CONTEXT_SIZE],
}

impl Default for ContextBuf {
    fn default() -> Self {
        Self {
            bytes: [0; CONTEXT_SIZE],
        }
    }
}

impl ContextBuf {
    fn get_u64(&self, off: usize) -> u64 {
        u64::from_le_bytes(self.bytes[off..off + 8].try_into().unwrap())
    }
    fn set_u64(&mut self, off: usize, v: u64) {
        self.bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn get_u32(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.bytes[off..off + 4].try_into().unwrap())
    }
    fn set_u32(&mut self, off: usize, v: u32) {
        self.bytes[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ExceptionRecord {
    code: u32,
    flags: u32,
    record: *mut ExceptionRecord,
    address: *mut c_void,
    num_params: u32,
    _pad: u32,
    info: [usize; 15],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ExceptionDebugInfo {
    exception_record: ExceptionRecord,
    first_chance: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CreateThreadDebugInfo {
    thread: Handle,
    thread_local_base: *mut c_void,
    start_address: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CreateProcessDebugInfo {
    file: Handle,
    process: Handle,
    thread: Handle,
    base_of_image: *mut c_void,
    debug_info_offset: u32,
    size_of_image: u32,
    thread_local_base: *mut c_void,
    start_address: *mut c_void,
    image_name: *mut c_void,
    unicode: u16,
    _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ExitThreadDebugInfo {
    exit_code: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ExitProcessDebugInfo {
    exit_code: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LoadDllDebugInfo {
    file: Handle,
    base_of_dll: *mut c_void,
    debug_info_offset: u32,
    debug_info_size: u32,
    image_name: *mut c_void,
    unicode: u16,
    _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UnloadDllDebugInfo {
    base_of_dll: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct OutputDebugStringDebugInfo {
    data: *mut c_void,
    unicode: u16,
    length: u16,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RipDebugInfo {
    process: Handle,
    error: u32,
    kind: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
union RawDebugUnion {
    exception: ExceptionDebugInfo,
    create_thread: CreateThreadDebugInfo,
    create_process: CreateProcessDebugInfo,
    exit_thread: ExitThreadDebugInfo,
    exit_process: ExitProcessDebugInfo,
    load_dll: LoadDllDebugInfo,
    unload_dll: UnloadDllDebugInfo,
    output_string: OutputDebugStringDebugInfo,
    rip: RipDebugInfo,
}

#[repr(C)]
struct RawDebugEvent {
    code: Dword,
    pid: Dword,
    tid: Dword,
    u: RawDebugUnion,
}

#[repr(C)]
#[derive(Default)]
struct StartupInfoW {
    cb: Dword,
    _pad0: Dword,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    reserved2_count: u16,
    _pad1: Dword,
    reserved2: *mut u8,
    std_input: Handle,
    std_output: Handle,
    std_error: Handle,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    pid: Dword,
    tid: Dword,
}

// ABI sizes verified against the mingw-w64 headers (winbase.h /
// minwinbase.h / winnt.h CONTEXT) for x86-64.
const _: () = assert!(std::mem::size_of::<RawDebugEvent>() == 176);
const _: () = assert!(std::mem::size_of::<StartupInfoW>() == 104);
const _: () = assert!(std::mem::size_of::<ProcessInformation>() == 24);
const _: () = assert!(std::mem::size_of::<ContextBuf>() == CONTEXT_SIZE);

unsafe extern "system" {
    fn CreateProcessW(
        app_name: *const u16,
        command_line: *mut u16,
        process_attrs: *mut c_void,
        thread_attrs: *mut c_void,
        inherit_handles: Bool,
        creation_flags: Dword,
        environment: *mut c_void,
        current_dir: *const u16,
        startup_info: *const StartupInfoW,
        process_info: *mut ProcessInformation,
    ) -> Bool;
    fn WaitForDebugEventEx(event: *mut RawDebugEvent, timeout_ms: Dword) -> Bool;
    fn ContinueDebugEvent(pid: Dword, tid: Dword, status: Dword) -> Bool;
    fn DebugActiveProcess(pid: Dword) -> Bool;
    fn DebugSetProcessKillOnExit(kill_on_exit: Bool) -> Bool;
    fn DebugActiveProcessStop(pid: Dword) -> Bool;
    fn OpenProcess(access: Dword, inherit_handle: Bool, pid: Dword) -> Handle;
    fn QueryFullProcessImageNameW(
        process: Handle,
        flags: Dword,
        exe_name: *mut u16,
        size: *mut Dword,
    ) -> Bool;
    fn CloseHandle(handle: Handle) -> Bool;
    fn TerminateProcess(handle: Handle, exit_code: u32) -> Bool;
    fn OpenThread(access: Dword, inherit_handle: Bool, tid: Dword) -> Handle;
    fn GetThreadContext(thread: Handle, context: *mut ContextBuf) -> Bool;
    fn SetThreadContext(thread: Handle, context: *const ContextBuf) -> Bool;
    fn ReadProcessMemory(
        process: Handle,
        base: *const c_void,
        buffer: *mut c_void,
        size: usize,
        bytes_read: *mut usize,
    ) -> Bool;
    fn WriteProcessMemory(
        process: Handle,
        base: *mut c_void,
        buffer: *const c_void,
        size: usize,
        bytes_written: *mut usize,
    ) -> Bool;
    fn VirtualProtectEx(
        process: Handle,
        base: *const c_void,
        size: usize,
        new_protect: Dword,
        old_protect: *mut Dword,
    ) -> Bool;
    fn FlushInstructionCache(process: Handle, base: *const c_void, size: usize) -> Bool;
    fn GetLastError() -> Dword;
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

fn close_handle(handle: Handle) {
    if !handle.is_null() {
        unsafe {
            CloseHandle(handle);
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decode an `OutputDebugString` payload: UTF-16LE when `unicode`,
/// otherwise lossy ANSI, with any trailing NUL terminator removed.
fn decode_debug_string(bytes: &[u8], unicode: bool) -> String {
    let text = if unicode {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    text.trim_end_matches('\0').to_string()
}

fn quoted(arg: &str) -> String {
    let mut out = String::from("\"");
    for ch in arg.chars() {
        if ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// ImageBase from the PE optional header of `path`, if it parses. The
/// loader's segment list starts at the first section (typically
/// ImageBase + 0x1000), so the file's own ImageBase is what turns
/// `lpBaseOfImage` into a load bias.
fn pe_image_base(path: &Path) -> Option<u64> {
    let bytes = std::fs::read(path).ok()?;
    let rd16 = |off: usize| -> Option<u16> {
        Some(u16::from_le_bytes(
            bytes.get(off..off + 2)?.try_into().ok()?,
        ))
    };
    let rd32 = |off: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(off..off + 4)?.try_into().ok()?,
        ))
    };
    let rd64 = |off: usize| -> Option<u64> {
        Some(u64::from_le_bytes(
            bytes.get(off..off + 8)?.try_into().ok()?,
        ))
    };
    let pe = rd32(0x3c)? as usize;
    if bytes.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = pe + 24;
    match rd16(opt)? {
        0x20b => rd64(opt + 24),
        0x10b => rd32(opt + 28).map(u64::from),
        _ => None,
    }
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
}

/// A debug event delivered by `wait_event` as a stop but not yet
/// continued: the thread stays suspended while the caller inspects
/// it, and the next resume passes `status` to `ContinueDebugEvent`.
#[derive(Clone, Copy, Debug)]
struct PendingStop {
    pid: Dword,
    tid: Dword,
    status: Dword,
}

pub struct Debugger {
    process: Handle,
    pid_u32: Dword,
    main_tid: Dword,
    stop_tid: Dword,
    threads: BTreeMap<Dword, Handle>,
    breakpoints: BTreeMap<u64, Breakpoint>,
    pub load_bias: u64,
    pub exe_path: String,
    pub exited: Option<i32>,
    /// Runtime address of the breakpoint the child is currently stopped
    // on (its byte already restored), so the next resume steps over it.
    hit_breakpoint: Option<u64>,
    /// Breakpoint address being single-stepped over; its
    /// EXCEPTION_SINGLE_STEP must not be mistaken for a fresh stop.
    stepping_over: Option<u64>,
    /// The EFLAGS trap flag was set by this backend for a single step
    /// and has not been cleared yet (the stepped instruction may fault
    /// and arrive as a different exception first).
    single_stepping: bool,
    pending: Option<PendingStop>,
    /// `OutputDebugString` text collected from debug events until
    /// [`Debugger::take_logs`] drains it.
    pending_logs: Vec<String>,
    detached: bool,
    /// True when the target pre-existed us (`attach`): drop/detach
    /// releases it instead of terminating it like a `launch`ed child.
    attached: bool,
    expected_base: u64,
    file_image_base: Option<u64>,
}

impl Debugger {
    /// Pure rbp-chain step used by `unwind_frames`; delegates to the
    /// free `next_frame` helper so external tests can reach it
    /// through the re-exported `NativeDebugger` type.
    pub fn next_frame(rbp: u64, read: impl Fn(u64) -> Option<u64>) -> Option<(u64, u64)> {
        next_frame(rbp, read)
    }

    /// Spawn `exe` under the Win32 debugger and wait for the initial
    /// breakpoint stop. `expected_base` is the lowest segment address
    /// from the loader, used (aligned down to 64K, the PE allocation
    /// granularity) as a fallback load base when the file's PE
    /// ImageBase cannot be read.
    pub fn launch(exe: &Path, args: &[String], expected_base: u64) -> Result<Self, String> {
        let file_image_base = pe_image_base(exe);
        let mut command = quoted(&exe.to_string_lossy());
        for arg in args {
            command.push(' ');
            command.push_str(&quoted(arg));
        }
        let mut command_line = wide(&command);
        let mut startup = StartupInfoW::default();
        startup.cb = std::mem::size_of::<StartupInfoW>() as Dword;
        let mut info = ProcessInformation::default();
        let ok = unsafe {
            CreateProcessW(
                std::ptr::null(),
                command_line.as_mut_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                DEBUG_ONLY_THIS_PROCESS,
                std::ptr::null_mut(),
                std::ptr::null(),
                &startup,
                &mut info,
            )
        };
        if ok == 0 {
            return Err(format!(
                "CreateProcessW {} failed: {}",
                exe.display(),
                last_error()
            ));
        }
        let mut dbg = Self {
            process: info.process,
            pid_u32: info.pid,
            main_tid: info.tid,
            stop_tid: info.tid,
            threads: BTreeMap::new(),
            breakpoints: BTreeMap::new(),
            load_bias: 0,
            exe_path: exe.to_string_lossy().into_owned(),
            exited: None,
            hit_breakpoint: None,
            stepping_over: None,
            single_stepping: false,
            pending: None,
            pending_logs: Vec::new(),
            detached: false,
            attached: false,
            expected_base,
            file_image_base,
        };
        // Prefer our own thread handle; the ProcessInformation handle
        // is ours to close either way (kept only as the fallback).
        match dbg.open_thread(info.tid) {
            h if !h.is_null() => {
                dbg.threads.insert(info.tid, h);
                close_handle(info.thread);
            }
            _ => {
                dbg.threads.insert(info.tid, info.thread);
            }
        }
        match dbg.wait_event()? {
            DebugEvent::Stopped { .. } => {}
            DebugEvent::Exited(code) => {
                return Err(format!("child exited ({code}) before initial breakpoint"));
            }
        }
        Ok(dbg)
    }

    /// Attach to the running process `pid` with `DebugActiveProcess`
    /// and wait for the initial breakpoint stop, returning in the
    /// same stopped state as `launch` (main thread stopped
    /// mid-execution, its stop pending for the next resume).
    /// `expected_base` is as for `launch`.
    ///
    /// The load bias comes from the attach stream's
    /// `CREATE_PROCESS_DEBUG_EVENT` exactly as in `launch`:
    /// `lpBaseOfImage` minus the exe file's PE ImageBase when the
    /// image path resolves (`QueryFullProcessImageNameW`, best
    /// effort), else minus `expected_base & !0xFFFF`. Existing
    /// threads reported by `CREATE_THREAD_DEBUG_EVENT` during the
    /// attach wait join the thread map like `launch`'s. The target
    /// pre-exists us, so kill-on-exit is cleared here and again in
    /// `detach`, and drop releases it via `detach` instead of
    /// terminating it.
    pub fn attach(pid: i32, expected_base: u64) -> Result<Self, String> {
        if pid <= 0 {
            return Err(format!("invalid pid {pid}"));
        }
        let pid_u32 = pid as u32;
        let process = unsafe { OpenProcess(PROCESS_ACCESS, 0, pid_u32) };
        if process.is_null() {
            let err = last_error();
            if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                return Err(format!(
                    "OpenProcess({pid}) failed: {err}; attach needs the \
                     same user/integrity level (or elevation) as the target"
                ));
            }
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                return Err(format!("OpenProcess({pid}) failed: {err}; no such process"));
            }
            return Err(format!("OpenProcess({pid}) failed: {err}"));
        }
        // Best effort only: naming the image lets the create-process
        // event use the file's PE ImageBase for the bias, as in
        // `launch`. Failure leaves the masked-`expected_base` path.
        let mut exe_path = String::new();
        {
            let mut buf = vec![0u16; 4096];
            let mut size = buf.len() as Dword;
            if unsafe { QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut size) } != 0 {
                buf.truncate(size as usize);
                exe_path = String::from_utf16_lossy(&buf)
                    .trim_end_matches('\0')
                    .to_string();
            }
        }
        let file_image_base = if exe_path.is_empty() {
            None
        } else {
            pe_image_base(Path::new(&exe_path))
        };
        if unsafe { DebugActiveProcess(pid_u32) } == 0 {
            // Not attached by us (e.g. already debugged elsewhere):
            // never call DebugActiveProcessStop on this path.
            let err = last_error();
            close_handle(process);
            return Err(match err.raw_os_error() {
                Some(code) if code == ERROR_ACCESS_DENIED as i32 => format!(
                    "DebugActiveProcess({pid}) failed: {err}; the process \
                     may already be debugged, or attach needs elevation / \
                     the same integrity level as the target"
                ),
                Some(code) if code == ERROR_INVALID_PARAMETER as i32 => {
                    format!("DebugActiveProcess({pid}) failed: {err}; no such process")
                }
                Some(code) if code == ERROR_DEBUG_ATTACH_FAILED as i32 => format!(
                    "DebugActiveProcess({pid}) failed: {err}; the process \
                     may already be debugged"
                ),
                _ => format!("DebugActiveProcess({pid}) failed: {err}"),
            });
        }
        let _ = unsafe { DebugSetProcessKillOnExit(0) };
        let mut dbg = Self {
            process,
            pid_u32,
            main_tid: 0,
            stop_tid: 0,
            threads: BTreeMap::new(),
            breakpoints: BTreeMap::new(),
            load_bias: 0,
            exe_path,
            exited: None,
            hit_breakpoint: None,
            stepping_over: None,
            single_stepping: false,
            pending: None,
            pending_logs: Vec::new(),
            detached: false,
            attached: true,
            expected_base,
            file_image_base,
        };
        // Consumes the create/load events and stops at the initial
        // breakpoint, leaving that stop pending like `launch` does.
        match dbg.wait_event() {
            Ok(DebugEvent::Stopped { .. }) => {}
            Ok(DebugEvent::Exited(code)) => {
                dbg.detach();
                return Err(format!("process {pid} exited ({code}) before attach stop"));
            }
            Err(e) => {
                dbg.detach();
                return Err(e);
            }
        }
        if dbg.main_tid == 0 {
            dbg.main_tid = dbg.active_tid();
        }
        if dbg.main_tid != 0 && !dbg.threads.contains_key(&dbg.main_tid) {
            dbg.register_thread(dbg.main_tid);
        }
        Ok(dbg)
    }

    fn open_thread(&self, tid: Dword) -> Handle {
        unsafe { OpenThread(THREAD_ACCESS, 0, tid) }
    }

    fn register_thread(&mut self, tid: Dword) {
        if self.threads.contains_key(&tid) {
            return;
        }
        let handle = self.open_thread(tid);
        if !handle.is_null() {
            self.threads.insert(tid, handle);
        }
        if self.stop_tid == 0 {
            self.stop_tid = tid;
        }
    }

    fn active_tid(&self) -> Dword {
        if let Some(p) = self.pending {
            p.tid
        } else if self.stop_tid != 0 {
            self.stop_tid
        } else {
            self.main_tid
        }
    }

    fn thread_handle(&self, tid: Dword) -> Result<Handle, String> {
        self.threads
            .get(&tid)
            .copied()
            .filter(|h| !h.is_null())
            .ok_or_else(|| format!("no handle for thread {tid}"))
    }

    fn get_context(&self, tid: Dword) -> Result<ContextBuf, String> {
        let handle = self.thread_handle(tid)?;
        let mut ctx = ContextBuf::default();
        ctx.set_u32(CTX_FLAGS, CONTEXT_FULL);
        let ok = unsafe { GetThreadContext(handle, &mut ctx) };
        if ok == 0 {
            return Err(format!("GetThreadContext thread {tid}: {}", last_error()));
        }
        Ok(ctx)
    }

    fn set_context(&self, tid: Dword, ctx: &mut ContextBuf) -> Result<(), String> {
        let handle = self.thread_handle(tid)?;
        ctx.set_u32(CTX_FLAGS, CONTEXT_FULL);
        let ok = unsafe { SetThreadContext(handle, ctx) };
        if ok == 0 {
            return Err(format!("SetThreadContext thread {tid}: {}", last_error()));
        }
        Ok(())
    }

    fn set_trap_flag(&mut self, tid: Dword) -> Result<(), String> {
        let mut ctx = self.get_context(tid)?;
        ctx.set_u64(CTX_EFLAGS, u64::from(ctx.get_u32(CTX_EFLAGS)) | EFLAGS_TF);
        self.set_context(tid, &mut ctx)?;
        self.single_stepping = true;
        Ok(())
    }

    /// Clear TF when this backend set it and no single-step trap has
    /// been consumed yet. Best effort: used on stop paths.
    fn clear_trap_flag_if_ours(&mut self, tid: Dword) {
        if !self.single_stepping {
            return;
        }
        self.single_stepping = false;
        if let Ok(mut ctx) = self.get_context(tid) {
            ctx.set_u64(CTX_EFLAGS, u64::from(ctx.get_u32(CTX_EFLAGS)) & !EFLAGS_TF);
            let _ = self.set_context(tid, &mut ctx);
        }
    }

    fn resume_pending(&mut self, status: Dword) -> Result<(), String> {
        if let Some(p) = self.pending.take() {
            let ok = unsafe { ContinueDebugEvent(p.pid, p.tid, status) };
            if ok == 0 {
                return Err(format!(
                    "ContinueDebugEvent({} {}): {}",
                    p.pid,
                    p.tid,
                    last_error()
                ));
            }
        }
        Ok(())
    }

    fn resume_pending_default(&mut self) -> Result<(), String> {
        let status = self.pending.map(|p| p.status).unwrap_or(DBG_CONTINUE);
        self.resume_pending(status)
    }

    /// Static (database) address -> runtime address in the child.
    pub fn runtime_addr(&self, static_addr: u64) -> u64 {
        static_addr.wrapping_add(self.load_bias)
    }

    pub fn pid(&self) -> i32 {
        self.pid_u32 as i32
    }

    /// Known thread ids: keys of the tracked thread-handle map
    /// (main thread plus CREATE_THREAD events, minus EXIT_THREAD),
    /// in numeric order.
    pub fn threads(&self) -> Vec<i32> {
        self.threads.keys().map(|&t| t as i32).collect()
    }

    /// Tid register/memory operations currently act on: the
    /// pending stop's thread, else the last stopped thread, else
    /// the main thread.
    pub fn current_tid(&self) -> i32 {
        self.active_tid() as i32
    }

    /// Always false: the backend auto-selects the stopped thread
    /// (pending stop / last stopped), so manual selection is
    /// unsupported.
    pub fn select_thread(&mut self, _tid: i32) -> bool {
        false
    }

    pub fn is_exited(&self) -> bool {
        self.exited.is_some()
    }

    /// Drain `OutputDebugString` text accumulated from debug events
    /// since the last call (mirrors the wine plugin's `take_logs`).
    pub fn take_logs(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_logs)
    }

    fn wait_event(&mut self) -> Result<DebugEvent, String> {
        loop {
            let mut ev: RawDebugEvent = unsafe { std::mem::zeroed() };
            let ok = unsafe { WaitForDebugEventEx(&mut ev, DWORD_INFINITE) };
            if ok == 0 {
                // ERROR_INVALID_HANDLE after the process has exited and
                // no events remain is possible on some systems; surface
                // it as an error with the OS message.
                return Err(format!("WaitForDebugEventEx: {}", last_error()));
            }
            let pid = ev.pid;
            let tid = ev.tid;
            match ev.code {
                EXCEPTION_DEBUG_EVENT => {
                    let info = unsafe { ev.u.exception };
                    let code = info.exception_record.code;
                    let addr = info.exception_record.address as usize as u64;
                    self.stop_tid = tid;
                    if code == EXCEPTION_SINGLE_STEP_CODE {
                        if let Some(at) = self.stepping_over.take() {
                            self.clear_trap_flag_if_ours(tid);
                            if self.breakpoints.contains_key(&at) {
                                self.insert_byte(at);
                                if let Some(bp) = self.breakpoints.get_mut(&at) {
                                    bp.inserted = true;
                                }
                            }
                            self.pending = Some(PendingStop {
                                pid,
                                tid,
                                status: DBG_CONTINUE,
                            });
                            return Ok(DebugEvent::Stopped {
                                reason: "stepped over breakpoint".to_string(),
                            });
                        }
                        self.clear_trap_flag_if_ours(tid);
                        self.pending = Some(PendingStop {
                            pid,
                            tid,
                            status: DBG_CONTINUE,
                        });
                        return Ok(DebugEvent::Stopped {
                            reason: "single-step".to_string(),
                        });
                    }
                    if code == EXCEPTION_BREAKPOINT_CODE {
                        let before = addr.wrapping_sub(1);
                        let at = if self.breakpoints.get(&before).is_some_and(|bp| bp.inserted) {
                            Some(before)
                        } else if self.breakpoints.get(&addr).is_some_and(|bp| bp.inserted) {
                            Some(addr)
                        } else {
                            None
                        };
                        self.clear_trap_flag_if_ours(tid);
                        if let Some(at) = at {
                            let original = self.breakpoints[&at].original;
                            self.restore_byte(at, original);
                            if let Some(bp) = self.breakpoints.get_mut(&at) {
                                bp.inserted = false;
                            }
                            let _ = self.set_register_value("rip", at);
                            self.hit_breakpoint = Some(at);
                            self.pending = Some(PendingStop {
                                pid,
                                tid,
                                status: DBG_CONTINUE,
                            });
                            return Ok(DebugEvent::Stopped {
                                reason: format!("breakpoint at 0x{at:X}"),
                            });
                        }
                        // A bare int3 (the loader's initial breakpoint
                        // or one executed by the program itself).
                        self.pending = Some(PendingStop {
                            pid,
                            tid,
                            status: DBG_CONTINUE,
                        });
                        return Ok(DebugEvent::Stopped {
                            reason: format!("breakpoint at 0x{addr:X}"),
                        });
                    }
                    // Any other exception: a faulted stepped instruction
                    // consumes our single-step state here.
                    self.stepping_over = None;
                    self.clear_trap_flag_if_ours(tid);
                    if info.first_chance != 0 {
                        self.pending = Some(PendingStop {
                            pid,
                            tid,
                            status: DBG_EXCEPTION_NOT_HANDLED,
                        });
                        return Ok(DebugEvent::Stopped {
                            reason: format!("exception 0x{code:08X} at 0x{addr:X}"),
                        });
                    }
                    let _ = unsafe { ContinueDebugEvent(pid, tid, DBG_EXCEPTION_NOT_HANDLED) };
                    continue;
                }
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = unsafe { ev.u.create_process };
                    if !info.base_of_image.is_null() {
                        let base = info.base_of_image as usize as u64;
                        self.load_bias = match self.file_image_base {
                            Some(image_base) => base.wrapping_sub(image_base),
                            None => base.wrapping_sub(self.expected_base & !0xFFFF),
                        };
                    }
                    close_handle(info.file);
                    self.register_thread(tid);
                    let _ = unsafe { ContinueDebugEvent(pid, tid, DBG_CONTINUE) };
                    continue;
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    self.register_thread(tid);
                    let _ = unsafe { ContinueDebugEvent(pid, tid, DBG_CONTINUE) };
                    continue;
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    if let Some(handle) = self.threads.remove(&tid) {
                        close_handle(handle);
                    }
                    let _ = unsafe { ContinueDebugEvent(pid, tid, DBG_CONTINUE) };
                    continue;
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    let code = unsafe { ev.u.exit_process.exit_code } as i32;
                    self.stepping_over = None;
                    self.single_stepping = false;
                    self.hit_breakpoint = None;
                    self.pending = None;
                    self.exited = Some(code);
                    for (_, handle) in std::mem::take(&mut self.threads) {
                        close_handle(handle);
                    }
                    let _ = unsafe { ContinueDebugEvent(pid, tid, DBG_CONTINUE) };
                    return Ok(DebugEvent::Exited(code));
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let info = unsafe { ev.u.load_dll };
                    close_handle(info.file);
                    let _ = unsafe { ContinueDebugEvent(pid, tid, DBG_CONTINUE) };
                    continue;
                }
                OUTPUT_DEBUG_STRING_EVENT => {
                    let info = unsafe { ev.u.output_string };
                    if let Some(text) = self.read_debug_string(&info) {
                        self.pending_logs.push(text);
                    }
                    let _ = unsafe { ContinueDebugEvent(pid, tid, DBG_CONTINUE) };
                    continue;
                }
                _ => {
                    let _ = unsafe { ContinueDebugEvent(pid, tid, DBG_CONTINUE) };
                    continue;
                }
            }
        }
    }

    fn write_byte(&self, addr: u64, byte: u8) -> bool {
        if self.process.is_null() {
            return false;
        }
        let value = byte;
        let mut written: usize = 0;
        let ok = unsafe {
            WriteProcessMemory(
                self.process,
                addr as *mut c_void,
                &value as *const u8 as *const c_void,
                1,
                &mut written,
            )
        };
        if ok != 0 && written == 1 {
            unsafe {
                FlushInstructionCache(self.process, addr as *const c_void, 1);
            }
            return true;
        }
        // Code pages are often PAGE_EXECUTE_READ: make the page
        // writable, retry, then restore the old protection.
        let mut old: Dword = 0;
        let prot_ok = unsafe {
            VirtualProtectEx(
                self.process,
                addr as *const c_void,
                1,
                PAGE_EXECUTE_READWRITE,
                &mut old,
            )
        };
        if prot_ok == 0 {
            return false;
        }
        written = 0;
        let ok = unsafe {
            WriteProcessMemory(
                self.process,
                addr as *mut c_void,
                &value as *const u8 as *const c_void,
                1,
                &mut written,
            )
        };
        unsafe {
            let mut ignored: Dword = 0;
            VirtualProtectEx(self.process, addr as *const c_void, 1, old, &mut ignored);
            FlushInstructionCache(self.process, addr as *const c_void, 1);
        }
        ok != 0 && written == 1
    }

    fn restore_byte(&self, addr: u64, original: u8) {
        let _ = self.write_byte(addr, original);
    }

    fn insert_byte(&self, addr: u64) {
        let _ = self.write_byte(addr, 0xcc);
    }

    /// If stopped on a hit breakpoint, single-step over its original
    /// instruction and reinsert the byte. Returns true when it stepped.
    fn step_over_hit_breakpoint(&mut self) -> bool {
        let Some(at) = self.hit_breakpoint.take() else {
            return false;
        };
        let Some(pending) = self.pending else {
            return false;
        };
        self.stepping_over = Some(at);
        if self.set_trap_flag(pending.tid).is_err() {
            self.stepping_over = None;
            return false;
        }
        if self.resume_pending(DBG_CONTINUE).is_err() {
            self.stepping_over = None;
            self.single_stepping = false;
            return false;
        }
        match self.wait_event() {
            Ok(_) => {
                self.stepping_over = None;
                // The single-step handler already reinserted on the
                // clean path; keep this for the faulted/non-step paths
                // (mirrors the ptrace backend).
                if self.breakpoints.contains_key(&at) {
                    self.insert_byte(at);
                    if let Some(bp) = self.breakpoints.get_mut(&at) {
                        bp.inserted = true;
                    }
                }
                true
            }
            Err(_) => {
                self.stepping_over = None;
                false
            }
        }
    }

    fn check_resumable(&self) -> Result<(), String> {
        if self.detached {
            return Err("debugger is detached".to_string());
        }
        if self.exited.is_some() {
            return Err("process has exited".to_string());
        }
        Ok(())
    }

    pub fn continue_(&mut self) -> Result<DebugEvent, String> {
        self.check_resumable()?;
        if self.step_over_hit_breakpoint() {
            // That step was the resume past the breakpoint; continue now.
        }
        self.resume_pending_default()?;
        self.wait_event()
    }

    pub fn step_into(&mut self) -> Result<DebugEvent, String> {
        self.check_resumable()?;
        if self.step_over_hit_breakpoint() {
            // Stopped after executing the breakpoint's instruction:
            // that is the step.
            return Ok(DebugEvent::Stopped {
                reason: "stepped over breakpoint".to_string(),
            });
        }
        let tid = self.active_tid();
        self.set_trap_flag(tid)?;
        self.resume_pending_default()?;
        self.wait_event()
    }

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
        match self.read_memory(runtime_addr, 1) {
            Ok(bytes) if !bytes.is_empty() => {
                let original = bytes[0];
                self.insert_byte(runtime_addr);
                self.breakpoints.insert(
                    runtime_addr,
                    Breakpoint {
                        original,
                        inserted: true,
                        temporary: true,
                    },
                );
            }
            _ => {}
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
        let bytes = self.read_memory(runtime_addr, 1)?;
        let original = *bytes
            .first()
            .ok_or_else(|| format!("no byte readable at 0x{runtime_addr:X} for breakpoint"))?;
        self.insert_byte(runtime_addr);
        self.breakpoints.insert(
            runtime_addr,
            Breakpoint {
                original,
                inserted: true,
                temporary: false,
            },
        );
        Ok(())
    }

    /// Conditional breakpoints are not evaluated by the Windows
    /// backend; an unconditional update behaves like `set_breakpoint`.
    pub fn set_breakpoint_with_condition(
        &mut self,
        runtime_addr: u64,
        condition: Option<super::BreakpointCondition>,
    ) -> Result<(), String> {
        if condition.is_some() {
            return Err(
                "conditional breakpoints unsupported by this platform's native backend".to_string(),
            );
        }
        self.set_breakpoint(runtime_addr)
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

    pub fn registers(&self) -> Result<Registers, String> {
        let ctx = self.get_context(self.active_tid())?;
        Ok(Registers {
            rax: ctx.get_u64(CTX_RAX),
            rbx: ctx.get_u64(CTX_RBX),
            rcx: ctx.get_u64(CTX_RCX),
            rdx: ctx.get_u64(CTX_RDX),
            rsi: ctx.get_u64(CTX_RSI),
            rdi: ctx.get_u64(CTX_RDI),
            rbp: ctx.get_u64(CTX_RBP),
            rsp: ctx.get_u64(CTX_RSP),
            r8: ctx.get_u64(CTX_R8),
            r9: ctx.get_u64(CTX_R9),
            r10: ctx.get_u64(CTX_R10),
            r11: ctx.get_u64(CTX_R11),
            r12: ctx.get_u64(CTX_R12),
            r13: ctx.get_u64(CTX_R13),
            r14: ctx.get_u64(CTX_R14),
            r15: ctx.get_u64(CTX_R15),
            rip: ctx.get_u64(CTX_RIP),
            eflags: u64::from(ctx.get_u32(CTX_EFLAGS)),
        })
    }

    fn write_registers(&self, regs: &Registers) -> Result<(), String> {
        let tid = self.active_tid();
        // GET first so untouched fields (segments, debug registers,
        // floating-point state) survive the write.
        let mut ctx = self.get_context(tid)?;
        ctx.set_u64(CTX_RAX, regs.rax);
        ctx.set_u64(CTX_RBX, regs.rbx);
        ctx.set_u64(CTX_RCX, regs.rcx);
        ctx.set_u64(CTX_RDX, regs.rdx);
        ctx.set_u64(CTX_RSI, regs.rsi);
        ctx.set_u64(CTX_RDI, regs.rdi);
        ctx.set_u64(CTX_RBP, regs.rbp);
        ctx.set_u64(CTX_RSP, regs.rsp);
        ctx.set_u64(CTX_R8, regs.r8);
        ctx.set_u64(CTX_R9, regs.r9);
        ctx.set_u64(CTX_R10, regs.r10);
        ctx.set_u64(CTX_R11, regs.r11);
        ctx.set_u64(CTX_R12, regs.r12);
        ctx.set_u64(CTX_R13, regs.r13);
        ctx.set_u64(CTX_R14, regs.r14);
        ctx.set_u64(CTX_R15, regs.r15);
        ctx.set_u64(CTX_RIP, regs.rip);
        ctx.set_u32(CTX_EFLAGS, regs.eflags as u32);
        self.set_context(tid, &mut ctx)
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

    /// Read and decode one `OutputDebugString` payload from the
    /// child. `nDebugStringLength` counts characters, so a Unicode
    /// string occupies twice as many bytes; the read is capped at
    /// [`MAX_OUTPUT_DEBUG_STRING_BYTES`]. `None` for a null/empty or
    /// unreadable payload.
    fn read_debug_string(&self, info: &OutputDebugStringDebugInfo) -> Option<String> {
        if info.data.is_null() || info.length == 0 {
            return None;
        }
        let char_bytes = if info.unicode != 0 { 2 } else { 1 };
        let byte_len = usize::from(info.length)
            .checked_mul(char_bytes)?
            .min(MAX_OUTPUT_DEBUG_STRING_BYTES);
        let bytes = self.read_memory(info.data as usize as u64, byte_len).ok()?;
        match decode_debug_string(&bytes, info.unicode != 0) {
            text if text.is_empty() => None,
            text => Some(text),
        }
    }

    pub fn read_memory(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if self.process.is_null() {
            return Err("no process handle".to_string());
        }
        let mut out = vec![0u8; len];
        let mut read: usize = 0;
        let ok = unsafe {
            ReadProcessMemory(
                self.process,
                addr as *const c_void,
                out.as_mut_ptr() as *mut c_void,
                len,
                &mut read,
            )
        };
        if read > 0 {
            // Partial reads are fine: return what was readable.
            out.truncate(read);
            return Ok(out);
        }
        let _ = ok;
        Err(format!(
            "ReadProcessMemory 0x{addr:X} (+{len}): {}",
            last_error()
        ))
    }

    fn read_qword(&self, addr: u64) -> Option<u64> {
        let bytes = self.read_memory(addr, 8).ok()?;
        if bytes.len() != 8 {
            return None;
        }
        Some(u64::from_le_bytes(bytes.try_into().unwrap()))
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
        super::unwind_stack_frames(&regs, max_frames, |addr| self.read_qword(addr), |_| None)
    }

    fn close_all_handles(&mut self) {
        for (_, handle) in std::mem::take(&mut self.threads) {
            close_handle(handle);
        }
        if !self.process.is_null() {
            close_handle(self.process);
            self.process = std::ptr::null_mut();
        }
    }

    pub fn detach(&mut self) {
        if self.detached {
            return;
        }
        self.detached = true;
        if self.exited.is_none() {
            let restore: Vec<(u64, u8)> = self
                .breakpoints
                .iter()
                .filter(|(_, bp)| bp.inserted)
                .map(|(addr, bp)| (*addr, bp.original))
                .collect();
            for (addr, original) in restore {
                self.restore_byte(addr, original);
            }
            self.breakpoints.clear();
            unsafe {
                DebugSetProcessKillOnExit(0);
            }
            if let Some(p) = self.pending.take() {
                let _ = unsafe { ContinueDebugEvent(p.pid, p.tid, DBG_CONTINUE) };
            }
            let _ = unsafe { DebugActiveProcessStop(self.pid_u32) };
        }
        self.close_all_handles();
    }
}

impl Drop for Debugger {
    fn drop(&mut self) {
        if self.attached {
            // Pre-existing target: release it instead of terminating.
            self.detach();
            return;
        }
        if !self.detached && self.exited.is_none() && !self.process.is_null() {
            unsafe {
                TerminateProcess(self.process, 1);
            }
        }
        self.close_all_handles();
    }
}

/// Headless session used by `--debug-run`: launch, break at each given
/// static address (or the entry point), continue, step once, print
/// registers+stack, then run to exit. Returns the transcript lines.
pub fn headless_session(
    exe: &std::path::Path,
    expected_base: u64,
    static_breakpoints: &[u64],
) -> Result<Vec<String>, String> {
    fn drain_logs(dbg: &mut Debugger, lines: &mut Vec<String>) {
        for text in dbg.take_logs() {
            lines.push(format!("[debug] output: {text}"));
        }
    }

    let mut lines = Vec::new();
    let symbol_db = super::symbol_db_for_exe(exe);
    let mut dbg = Debugger::launch(exe, &[], expected_base)?;
    lines.push(format!(
        "[debug] launched pid {} bias 0x{:X}",
        dbg.pid(),
        dbg.load_bias
    ));
    drain_logs(&mut dbg, &mut lines);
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
    drain_logs(&mut dbg, &mut lines);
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
        drain_logs(&mut dbg, &mut lines);
        let mut stops = 0usize;
        loop {
            match dbg.continue_()? {
                DebugEvent::Exited(code) => {
                    lines.push(format!("[debug] exited {code}"));
                    drain_logs(&mut dbg, &mut lines);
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
            drain_logs(&mut dbg, &mut lines);
        }
    } else {
        lines.push("[debug] already exited".to_string());
    }
    Ok(lines)
}
