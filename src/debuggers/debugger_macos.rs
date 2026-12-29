//! macOS Mach debugger backend: best effort, unverified on a Mac.
//!
//! This file was written on a Linux host with no macOS target/toolchain
//! available, so it has not been compiled or run. It is excluded from
//! Linux builds by the `cfg` gate in `debugger.rs`. Expect to fix
//! constants/signatures against the macOS SDK headers on first build
//! (`mach/message.h`, `mach/task.h`, `mach/thread_status.h` /
//! `mach/arm/thread_status.h`, `mach/vm_protect.h`, `mach/exc.defs`).
//!
//! API mirrors `debugger_stub.rs` / `debugger_linux.rs`: the x86_64-shaped
//! `Registers`, `DebugEvent`, `Debugger` methods and `headless_session`.
//! On ARM64 the mapping into those fields is the same best-effort one the
//! GDB backend uses (`debugger.rs::gdb_regs_to_x86`): rax=x0, rbx=x1,
//! rcx=x2, rdx=x3, rsi=x4, rdi=x5, rbp=x29/fp, rsp=sp, r8..r15=x8..x15,
//! rip=pc, eflags=cpsr. ARM64 x16..x28 and lr are preserved across
//! `set_register` read-modify-write but are not visible through
//! `Registers`.
//!
//! Privileges (the common failure): `task_for_pid` needs a Mach task
//! port for the child. That requires root, or a debugger entitlement
//! (`com.apple.security.cs.debugger` / `get-task-allow`, e.g. via
//! `codesign -s - --entitlements ...` on the debugger binary). A plain
//! unsigned `cargo` build will normally fail here. SIP additionally
//! blocks task ports for system/Apple binaries regardless, and
//! hardened-runtime/library-validation targets may refuse vm_write
//! patching. `launch` reports all of this in its error.
//!
//! How it works:
//! - spawn, `task_for_pid`, `task_suspend`, pick the main thread
//!   (largest CPU time from `thread_info`; heuristic), freeze every
//!   other thread with `thread_suspend` and keep them frozen for the
//!   session (documented limitation: only the main thread is debugged,
//!   threads created later are not tracked), `task_resume` so every
//!   thread is left with exactly one outstanding suspend (main thread
//!   suspended by us, launch returns stopped like the Linux exec stop).
//! - `attach` is the same machinery on a pre-existing process:
//!   `task_for_pid`, then `task_suspend` freezes every existing
//!   thread wherever it was running and the per-thread suspends
//!   above leave the main thread stopped and the others frozen for
//!   the session (resumed on detach/drop). The target is not killed
//!   on detach/drop, and its `EXC_BREAKPOINT` port is replaced (the
//!   previous port is not saved/restored).
//! - install a task exception port (`mach_port_allocate` receive right
//!   + `mach_port_insert_right` send right +
//!   `task_set_exception_ports` with `EXC_MASK_BREAKPOINT`). A receiver
//!   thread `mach_msg`s on it. This is required on Mach: a software
//!   breakpoint trap is delivered synchronously by the kernel, so a
//!   suspend-and-poll loop (and a TF-flag spin for single-step) almost
//!   always loses the trap to the default SIGTRAP handler. The exit
//!   side still polls (`waitpid(WNOHANG)` on a 5 ms condvar timeout).
//! - breakpoint hit: the kernel holds the thread in the exception
//!   until we reply. We restore the original bytes, reset pc to the
//!   breakpoint address, and deliberately do *not* ack yet, so reads
//!   (`registers`, `read_memory`, `set_register`) happen while the
//!   thread is held. Continuing steps over the hit breakpoint first:
//!   arm the trap flag (x86_64 `rflags.TF`), ack the held exception so
//!   the original instruction executes, catch the step trap, reinsert
//!   the byte, `thread_suspend` *before* acking that trap so the
//!   thread stays stopped, then resume for real.
//! - `step_into` from a stopped state arms TF and resumes; the kernel
//!   traps after one instruction and the same suspend-before-ack path
//!   stops it. ARM64 has no TF in the Mach thread state (single-step
//!   is MDSCR_EL1.SS, not exposed here), so `set_tf` is a no-op there
//!   and stepping degenerates to running until the next trap/exit.
//! - memory via `vm_read_overwrite`; writes (breakpoint patching)
//!   via `mach_vm_protect` READ|WRITE|COPY, `vm_write`, restore
//!   READ|EXECUTE, plus `sys_dcache_flush`/`sys_icache_invalidate`
//!   on ARM64. Breakpoint bytes: `0xCC` on x86_64, `BRK #0`
//!   (`00 00 20 D4`) on ARM64.
//! - load bias: best effort `TASK_DYLD_INFO` + first `dyld_image_info`
//!   entries of `dyld_all_image_infos` matched by basename. That
//!   layout is dyld-version dependent; any failure falls back to 0
//!   (non-PIE/static addresses then still work, PIE ones won't).
//!
//! Unverified/risky areas to check first on a Mac: Mach msg header /
//! MIG reply-id (+100) and `msgh_bits` construction in the receiver,
//! `thread_suspend` on an exception-held thread,
//! `mach_vm_protect` set-maximum semantics on text pages, and
//! the spawn-to-`task_suspend` race (the child may run briefly before
//! we freeze it; a suspended-spawn via `posix_spawnattr` flags or a
//! SIGSTOP wrapper child would close it).
//!
//! Status: BEST-EFFORT (uncompiled)

use std::collections::BTreeMap;
use std::ffi::c_int;
#[cfg(target_arch = "aarch64")]
use std::ffi::c_void;
use std::io;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

// --- Mach types and constants (verify against SDK headers) -------------

type MachPort = u32;
type KernReturn = i32;
type VmAddress = u64;
type VmSize = u64;

const KERN_SUCCESS: KernReturn = 0;
const MACH_PORT_NULL: MachPort = 0;
const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
const MACH_MSG_TYPE_MOVE_SEND_ONCE: u32 = 18; // mach/message.h (17 = MOVE_SEND)
const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;
const MACH_SEND_MSG: u32 = 1;
const MACH_RCV_MSG: u32 = 2;
const MACH_RCV_TIMEOUT: u32 = 0x100;
const EXC_RECV_TIMEOUT_MS: u32 = 100;
/// MIG replies use request id + 100.
const MIG_REPLY_ID_OFFSET: u32 = 100;

/// EXC_BREAKPOINT is exception type 6; mask is `1 << (type - 1)`.
const EXC_MASK_BREAKPOINT: u32 = 1 << 5;
/// EXCEPTION_DEFAULT (0) keeps the simple `exception_raise` message;
/// MACH_EXCEPTION_CODES carries 64-bit exception codes.
const EXCEPTION_DEFAULT: i32 = 0;
const MACH_EXCEPTION_CODES: i32 = i32::MIN;
#[cfg(target_arch = "x86_64")]
const THREAD_STATE_NONE: u32 = 13; // i386/thread_status.h: `#define THREAD_STATE_NONE 13`
#[cfg(target_arch = "aarch64")]
const THREAD_STATE_NONE: u32 = 5; // arm/thread_status.h: `#define THREAD_STATE_NONE 5`
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const THREAD_STATE_NONE: u32 = 0;

#[cfg(target_arch = "x86_64")]
const THREAD_STATE_FLAVOR: u32 = 4; // i386/thread_status.h: `#define x86_THREAD_STATE64 4`
#[cfg(target_arch = "aarch64")]
const THREAD_STATE_FLAVOR: u32 = 6; // arm/thread_status.h: `#define ARM_THREAD_STATE64 6`
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const THREAD_STATE_FLAVOR: u32 = THREAD_STATE_NONE;

const THREAD_BASIC_INFO: u32 = 3;
/// mach/thread_info.h: `#define THREAD_BASIC_INFO_COUNT
/// ((mach_msg_type_number_t) (sizeof(thread_basic_info_data_t) /
/// sizeof(natural_t)))`. thread_basic_info is user_time + system_time
/// (time_value_t: seconds + microseconds, 2 words each) plus cpu_usage,
/// policy, run_state, flags, suspend_count, sleep_time (1 word each)
/// = 10 words (40 bytes).
const THREAD_BASIC_INFO_COUNT: u32 = 10;
const TASK_DYLD_INFO: u32 = 22;

const VM_PROT_READ: u32 = 0x1;
const VM_PROT_WRITE: u32 = 0x2;
const VM_PROT_EXECUTE: u32 = 0x4;
const VM_PROT_COPY: u32 = 0x8;

const WNOHANG: c_int = 1;
const EINTR: c_int = 4;
const ECHILD: c_int = 10;
const ESRCH: c_int = 3;
#[cfg(target_arch = "x86_64")]
const TF_FLAG: u64 = 0x100; // x86 rflags trap flag

#[cfg(target_arch = "x86_64")]
const BP_BYTES: &[u8] = &[0xCC];
#[cfg(target_arch = "aarch64")]
const BP_BYTES: &[u8] = &[0x00, 0x00, 0x20, 0xD4]; // BRK #0, little-endian
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const BP_BYTES: &[u8] = &[0xCC];

/// pc reported at a breakpoint trap relative to the breakpoint address:
/// x86 int3 leaves rip one past the 0xCC; ARM64 BRK reports the BRK pc.
/// The other candidate is also tried in `breakpoint_hit_addr`.
#[cfg(target_arch = "x86_64")]
const BP_PC_OFFSET: u64 = 1;
#[cfg(not(target_arch = "x86_64"))]
const BP_PC_OFFSET: u64 = 0;

unsafe extern "C" {
    fn mach_task_self() -> MachPort;
    fn task_for_pid(target: MachPort, pid: c_int, task: *mut MachPort) -> KernReturn;
    fn task_suspend(task: MachPort) -> KernReturn;
    fn task_resume(task: MachPort) -> KernReturn;
    fn task_threads(
        task: MachPort,
        thread_list: *mut *mut MachPort,
        thread_count: *mut u32,
    ) -> KernReturn;
    fn thread_suspend(thread: MachPort) -> KernReturn;
    fn thread_resume(thread: MachPort) -> KernReturn;
    fn thread_info(thread: MachPort, flavor: u32, info: *mut u32, count: *mut u32) -> KernReturn;
    fn thread_get_state(
        thread: MachPort,
        flavor: u32,
        state: *mut u32,
        count: *mut u32,
    ) -> KernReturn;
    fn thread_set_state(thread: MachPort, flavor: u32, state: *const u32, count: u32)
    -> KernReturn;
    fn task_info(task: MachPort, flavor: u32, info: *mut u32, count: *mut u32) -> KernReturn;
    fn task_set_exception_ports(
        task: MachPort,
        mask: u32,
        new_port: MachPort,
        behavior: i32,
        new_flavor: u32,
    ) -> KernReturn;
    fn mach_port_allocate(task: MachPort, right: u32, name: *mut MachPort) -> KernReturn;
    fn mach_port_insert_right(
        task: MachPort,
        name: MachPort,
        sright: MachPort,
        sright_type: u32,
    ) -> KernReturn;
    fn mach_port_deallocate(task: MachPort, name: MachPort) -> KernReturn;
    fn mach_msg(
        msg: *mut MachMsgHeader,
        option: u32,
        send_size: u32,
        rcv_size: u32,
        rcv_name: MachPort,
        timeout: u32,
        notify: MachPort,
    ) -> KernReturn;
    fn mach_vm_protect(
        task: MachPort,
        address: VmAddress,
        size: VmSize,
        set_maximum: c_int,
        new_protection: u32,
    ) -> KernReturn;
    fn vm_read_overwrite(
        target_task: MachPort,
        address: VmAddress,
        size: VmSize,
        data: VmAddress,
        data_out_size: *mut VmSize,
    ) -> KernReturn;
    fn vm_write(
        target_task: MachPort,
        address: VmAddress,
        data: VmAddress,
        data_count: u32,
    ) -> KernReturn;
    fn vm_deallocate(task: MachPort, address: VmAddress, size: VmSize) -> KernReturn;
    fn getpagesize() -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut u8, size: u32) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn __error() -> *mut c_int; // Darwin errno location (not __errno_location)
    #[cfg(target_arch = "aarch64")]
    fn sys_icache_invalidate(start: *mut c_void, len: u64);
    #[cfg(target_arch = "aarch64")]
    fn sys_dcache_flush(start: *mut c_void, len: u64);
}

fn errno() -> i32 {
    unsafe { *__error() }
}

fn task_self() -> MachPort {
    unsafe { mach_task_self() }
}

fn kr_err(what: &str, kr: KernReturn) -> String {
    format!("{what} failed: kern_return 0x{:08X}", kr as u32)
}

fn check(what: &str, kr: KernReturn) -> Result<(), String> {
    if kr == KERN_SUCCESS {
        Ok(())
    } else {
        Err(kr_err(what, kr))
    }
}

fn deallocate_self(port: MachPort) {
    if port != MACH_PORT_NULL {
        let _ = unsafe { mach_port_deallocate(task_self(), port) };
    }
}

fn page_size() -> u64 {
    let n = unsafe { getpagesize() };
    if n <= 0 { 4096 } else { n as u64 }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Exe path of a running `pid` (`proc_pidpath`), for the dyld load
/// bias. Empty on any failure (bias then falls back to 0, as in
/// `compute_load_bias`'s other failure paths).
fn pid_exe_path(pid: c_int) -> String {
    let mut buf = vec![0u8; 4096];
    let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr(), buf.len() as u32) };
    if n <= 0 {
        return String::new();
    }
    buf.truncate((n as usize).min(buf.len()));
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

// --- Mach thread state ---------------------------------------------------

/// `x86_thread_state64_t` (mach/i386/_structs.h: `__rax, __rbx, __rcx,
/// __rdx, __rdi, __rsi, __rbp, __rsp, __r8..__r15, __rip, __rflags,
/// __cs, __fs, __gs`): 21 x u64 = 168 bytes, so
/// `x86_THREAD_STATE64_COUNT` (= sizeof / sizeof(int)) is 42 words.
/// Note rdi comes before rsi here, unlike `Registers`.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct X86ThreadState64 {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rdi: u64,
    rsi: u64,
    rbp: u64,
    rsp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
    cs: u64,
    fs: u64,
    gs: u64,
}

/// `arm_thread_state64_t`: x0..x28, fp, lr, sp, pc, cpsr, pad.
/// mach/arm/_structs.h user (non-opaque) definition ends
/// `__uint32_t __cpsr; __uint32_t __pad; /* Same size for 32-bit or
/// 64-bit clients */`; the kernel/opaque spelling of the same last
/// word is `flags`/`__opaque_flags`, also u32. Total 33 x u64 + 2 x u32
/// = 272 bytes, so `ARM_THREAD_STATE64_COUNT` is 68 words.
#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ArmThreadState64 {
    pub x: [u64; 29],
    pub fp: u64,
    pub lr: u64,
    pub sp: u64,
    pub pc: u64,
    pub cpsr: u32,
    pub pad: u32,
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UnsupportedThreadState {
    _pad: [u32; 64],
}

#[cfg(target_arch = "x86_64")]
type RawThreadState = X86ThreadState64;
#[cfg(target_arch = "aarch64")]
type RawThreadState = ArmThreadState64;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
type RawThreadState = UnsupportedThreadState;

#[cfg(target_arch = "x86_64")]
const _: () = assert!(std::mem::size_of::<X86ThreadState64>() == 168); // 42 words
#[cfg(target_arch = "aarch64")]
const _: () = assert!(std::mem::size_of::<ArmThreadState64>() == 272); // 68 words

#[cfg(target_arch = "x86_64")]
pub fn raw_to_registers(s: &X86ThreadState64) -> Registers {
    Registers {
        rax: s.rax,
        rbx: s.rbx,
        rcx: s.rcx,
        rdx: s.rdx,
        rsi: s.rsi,
        rdi: s.rdi,
        rbp: s.rbp,
        rsp: s.rsp,
        r8: s.r8,
        r9: s.r9,
        r10: s.r10,
        r11: s.r11,
        r12: s.r12,
        r13: s.r13,
        r14: s.r14,
        r15: s.r15,
        rip: s.rip,
        eflags: s.rflags,
    }
}

#[cfg(target_arch = "aarch64")]
pub fn raw_to_registers(s: &ArmThreadState64) -> Registers {
    // Best-effort mapping for the x86_64-shaped Registers (see header).
    // x16..x28 and lr have no field here and are dropped on read.
    Registers {
        rax: s.x[0],
        rbx: s.x[1],
        rcx: s.x[2],
        rdx: s.x[3],
        rsi: s.x[4],
        rdi: s.x[5],
        rbp: s.fp,
        rsp: s.sp,
        r8: s.x[8],
        r9: s.x[9],
        r10: s.x[10],
        r11: s.x[11],
        r12: s.x[12],
        r13: s.x[13],
        r14: s.x[14],
        r15: s.x[15],
        rip: s.pc,
        eflags: s.cpsr as u64,
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn raw_to_registers(_s: &UnsupportedThreadState) -> Registers {
    Registers::default()
}

#[cfg(target_arch = "x86_64")]
pub fn apply_registers(s: &mut X86ThreadState64, r: &Registers) {
    s.rax = r.rax;
    s.rbx = r.rbx;
    s.rcx = r.rcx;
    s.rdx = r.rdx;
    s.rsi = r.rsi;
    s.rdi = r.rdi;
    s.rbp = r.rbp;
    s.rsp = r.rsp;
    s.r8 = r.r8;
    s.r9 = r.r9;
    s.r10 = r.r10;
    s.r11 = r.r11;
    s.r12 = r.r12;
    s.r13 = r.r13;
    s.r14 = r.r14;
    s.r15 = r.r15;
    s.rip = r.rip;
    s.rflags = r.eflags;
    // cs/fs/gs preserved from the snapshot.
}

#[cfg(target_arch = "aarch64")]
pub fn apply_registers(s: &mut ArmThreadState64, r: &Registers) {
    s.x[0] = r.rax;
    s.x[1] = r.rbx;
    s.x[2] = r.rcx;
    s.x[3] = r.rdx;
    s.x[4] = r.rsi;
    s.x[5] = r.rdi;
    s.x[8] = r.r8;
    s.x[9] = r.r9;
    s.x[10] = r.r10;
    s.x[11] = r.r11;
    s.x[12] = r.r12;
    s.x[13] = r.r13;
    s.x[14] = r.r14;
    s.x[15] = r.r15;
    s.fp = r.rbp;
    s.sp = r.rsp;
    s.pc = r.rip;
    s.cpsr = r.eflags as u32;
    // x[6..8], x[16..29] and lr preserved from the snapshot.
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn apply_registers(_s: &mut UnsupportedThreadState, _r: &Registers) {}

#[cfg(target_arch = "x86_64")]
fn raw_pc(s: &X86ThreadState64) -> u64 {
    s.rip
}
#[cfg(target_arch = "aarch64")]
fn raw_pc(s: &ArmThreadState64) -> u64 {
    s.pc
}
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn raw_pc(_s: &UnsupportedThreadState) -> u64 {
    0
}

#[cfg(target_arch = "x86_64")]
fn raw_set_pc(s: &mut X86ThreadState64, pc: u64) {
    s.rip = pc;
}
#[cfg(target_arch = "aarch64")]
fn raw_set_pc(s: &mut ArmThreadState64, pc: u64) {
    s.pc = pc;
}
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn raw_set_pc(_s: &mut UnsupportedThreadState, _pc: u64) {}

#[cfg(target_arch = "x86_64")]
fn raw_set_tf(s: &mut X86ThreadState64, enable: bool) {
    if enable {
        s.rflags |= TF_FLAG;
    } else {
        s.rflags &= !TF_FLAG;
    }
}
#[cfg(not(target_arch = "x86_64"))]
fn raw_set_tf(_s: &mut RawThreadState, _enable: bool) {
    // No trap flag in the Mach ARM64 thread state; single-step there
    // needs MDSCR_EL1.SS, which thread state does not expose.
}

// --- Public register/event types (identical to the stub/linux ones) -----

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

    /// Build `Registers` from raw ARM64 thread-state parts; delegates
    /// to `raw_to_registers` so external tests can reach the mapping
    /// through the re-exported `Registers` type.
    #[cfg(target_arch = "aarch64")]
    pub fn from_arm64_raw_parts(
        x: [u64; 29],
        fp: u64,
        lr: u64,
        sp: u64,
        pc: u64,
        cpsr: u32,
    ) -> Self {
        raw_to_registers(&ArmThreadState64 {
            x,
            fp,
            lr,
            sp,
            pc,
            cpsr,
            pad: 0,
        })
    }

    /// Write `Registers` back into raw ARM64 thread-state parts
    /// seeded from the given parts; delegates to `apply_registers`.
    #[cfg(target_arch = "aarch64")]
    pub fn to_arm64_raw_parts(
        &self,
        x: [u64; 29],
        fp: u64,
        lr: u64,
        sp: u64,
        pc: u64,
        cpsr: u32,
    ) -> ([u64; 29], u64, u64, u64, u64, u32) {
        let mut s = ArmThreadState64 {
            x,
            fp,
            lr,
            sp,
            pc,
            cpsr,
            pad: 0,
        };
        apply_registers(&mut s, self);
        (s.x, s.fp, s.lr, s.sp, s.pc, s.cpsr)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameInfo {
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub func_addr: Option<u64>,
}

/// Same rbp-chain step as the Linux backend.
fn next_frame(rbp: u64, read: impl Fn(u64) -> Option<u64>) -> Option<(u64, u64)> {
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
pub struct Breakpoint {
    pub original: Vec<u8>,
    pub inserted: bool,
    pub temporary: bool,
}

// --- Exception receiver thread -------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MachMsgHeader {
    msgh_bits: u32,
    msgh_size: u32,
    msgh_remote_port: MachPort,
    msgh_local_port: MachPort,
    msgh_voucher_port: MachPort,
    msgh_id: u32,
}

/// Oversized receive buffer (512 bytes); only the header fields and
/// the reply destination are consumed, so the exact
/// `exception_raise` body layout does not matter here.
#[repr(C)]
#[derive(Clone, Copy)]
struct ExceptionRecvBuffer {
    header: MachMsgHeader,
    words: [u32; 124],
}

impl Default for ExceptionRecvBuffer {
    fn default() -> Self {
        Self {
            header: MachMsgHeader::default(),
            words: [0; 124],
        }
    }
}

/// `exception_raise_reply`: header + NDR record (12 bytes) + RetCode.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ExceptionReply {
    header: MachMsgHeader,
    ndr: [u32; 3],
    ret_code: KernReturn,
}

const _: () = assert!(std::mem::size_of::<ExceptionReply>() == 40);
const _: () = assert!(std::mem::size_of::<MachMsgHeader>() == 24);

#[derive(Clone, Copy, Debug)]
enum ExcState {
    Idle,
    Pending { reply_port: MachPort, reply_id: u32 },
    Acked,
    Shutdown,
}

struct ExcShared {
    state: Mutex<ExcState>,
    got: Condvar,
    done: Condvar,
}

impl ExcShared {
    fn new() -> Self {
        Self {
            state: Mutex::new(ExcState::Idle),
            got: Condvar::new(),
            done: Condvar::new(),
        }
    }
    /// Release a thread held in a breakpoint exception (MIG reply OK).
    fn ack(&self) {
        let mut st = lock_mutex(&self.state);
        if matches!(*st, ExcState::Pending { .. }) {
            *st = ExcState::Acked;
            self.done.notify_all();
        }
    }
    fn shutdown(&self) {
        let mut st = lock_mutex(&self.state);
        *st = ExcState::Shutdown;
        self.got.notify_all();
        self.done.notify_all();
    }
}

fn lock_mutex<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait_condvar<'a, T>(cv: &Condvar, g: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(g).unwrap_or_else(|e| e.into_inner())
}

fn wait_condvar_timeout<'a, T>(
    cv: &Condvar,
    g: MutexGuard<'a, T>,
    d: Duration,
) -> (MutexGuard<'a, T>, bool) {
    match cv.wait_timeout(g, d) {
        Ok((g, r)) => (g, r.timed_out()),
        Err(e) => {
            let (g, r) = e.into_inner();
            (g, r.timed_out())
        }
    }
}

enum ExcPoll {
    Pending,
    Timeout,
    Shutdown,
}

fn exception_thread_main(exc_port: MachPort, shared: Arc<ExcShared>, shutdown: Arc<AtomicBool>) {
    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let mut buf = ExceptionRecvBuffer::default();
        buf.header.msgh_local_port = exc_port;
        buf.header.msgh_size = std::mem::size_of::<ExceptionRecvBuffer>() as u32;
        let kr = unsafe {
            mach_msg(
                &mut buf.header,
                MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                0,
                std::mem::size_of::<ExceptionRecvBuffer>() as u32,
                exc_port,
                EXC_RECV_TIMEOUT_MS,
                MACH_PORT_NULL,
            )
        };
        if kr != KERN_SUCCESS {
            continue; // timeout (the usual case) or transient drop
        }
        let reply_port = buf.header.msgh_local_port;
        let reply_id = buf.header.msgh_id;
        let reply_now = {
            let mut st = lock_mutex(&shared.state);
            *st = ExcState::Pending {
                reply_port,
                reply_id,
            };
            shared.got.notify_all();
            // Hold the faulting thread inside the kernel until the
            // debugger side has handled the trap and acked.
            while matches!(*st, ExcState::Pending { .. }) {
                st = wait_condvar(&shared.done, st);
            }
            let now = matches!(*st, ExcState::Acked);
            *st = ExcState::Idle;
            shared.got.notify_all();
            now
        };
        if reply_now {
            let mut reply = ExceptionReply::default();
            reply.header.msgh_bits = MACH_MSG_TYPE_MOVE_SEND_ONCE;
            reply.header.msgh_size = std::mem::size_of::<ExceptionReply>() as u32;
            reply.header.msgh_remote_port = reply_port;
            reply.header.msgh_local_port = MACH_PORT_NULL;
            reply.header.msgh_id = reply_id.wrapping_add(MIG_REPLY_ID_OFFSET);
            reply.ret_code = KERN_SUCCESS;
            let _ = unsafe {
                mach_msg(
                    &mut reply.header,
                    MACH_SEND_MSG,
                    reply.header.msgh_size,
                    0,
                    MACH_PORT_NULL,
                    0,
                    MACH_PORT_NULL,
                )
            };
        }
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
    }
}

/// Heuristic main-thread pick: the thread with the most CPU time in
/// its basic info (ties keep the earliest). lldb instead asks dyld /
/// the initial thread; this is only a fallback-grade heuristic.
fn pick_main_thread(threads: &[MachPort]) -> MachPort {
    let mut best = threads.first().copied().unwrap_or(MACH_PORT_NULL);
    let mut best_total: u64 = 0;
    let mut seen = false;
    for &t in threads {
        // mach/thread_info.h `THREAD_BASIC_INFO_COUNT` is
        // sizeof(thread_basic_info_data_t) / sizeof(natural_t) = 10 words
        // (see the constant). Only info[0..4] is read (after the
        // count < 4 check).
        let mut info = [0u32; THREAD_BASIC_INFO_COUNT as usize];
        let mut count = THREAD_BASIC_INFO_COUNT;
        let kr = unsafe { thread_info(t, THREAD_BASIC_INFO, info.as_mut_ptr(), &mut count) };
        if kr != KERN_SUCCESS || count < 4 {
            continue;
        }
        // user sec/usec, system sec/usec
        let total = (info[0] as u64)
            .saturating_mul(1_000_000)
            .saturating_add(info[1] as u64)
            .saturating_add(
                (info[2] as u64)
                    .saturating_mul(1_000_000)
                    .saturating_add(info[3] as u64),
            );
        if !seen || total > best_total {
            best = t;
            best_total = total;
            seen = true;
        }
    }
    best
}

/// Breakpoint address for a trapped pc, or None. Tries pc-BP_PC_OFFSET
/// first (the documented trap pc for this arch), then pc itself and
/// pc-BP_LEN (the other arch's conventions), so a wrong assumption
/// degrades instead of missing.
pub fn breakpoint_hit_addr(pc: u64, bps: &BTreeMap<u64, Breakpoint>) -> Option<u64> {
    let candidates = [
        pc.wrapping_sub(BP_PC_OFFSET),
        pc,
        pc.wrapping_sub(BP_BYTES.len() as u64),
    ];
    candidates.into_iter().find(|addr| bps.contains_key(addr))
}

// --- Debugger --------------------------------------------------------------

pub struct Debugger {
    child: Option<Child>,
    pid: i32,
    task: MachPort,
    main_thread: MachPort,
    /// Secondary threads frozen at launch; kept suspended (and their
    /// ports held) until detach/drop resumes them. Threads the child
    /// creates later are not tracked.
    frozen_threads: Vec<MachPort>,
    breakpoints: BTreeMap<u64, Breakpoint>,
    pub load_bias: u64,
    pub exe_path: String,
    pub exited: Option<i32>,
    /// Breakpoint the main thread is stopped on. Its byte is already
    /// restored and the thread is still held inside the Mach
    /// exception (no reply sent yet) when this is set.
    hit_breakpoint: Option<u64>,
    /// Breakpoint being single-stepped over (TF armed); its step trap
    /// must not be mistaken for a fresh hit at the same address.
    stepping_over: Option<u64>,
    /// A TF single-step (step_into) trap is expected next.
    single_stepping: bool,
    /// We hold an outstanding `thread_suspend` on the main thread.
    main_suspended: bool,
    /// Main thread is held by the kernel in an unacked exception.
    exception_held: bool,
    /// `task_suspend` still outstanding (only transiently at launch).
    task_suspended: bool,
    exc_port: MachPort,
    exc_state: Option<Arc<ExcShared>>,
    exc_shutdown: Option<Arc<AtomicBool>>,
    exc_thread: Option<JoinHandle<()>>,
}

impl Debugger {
    /// Breakpoint address for a trapped pc among `breakpoint_addrs`;
    /// delegates to the free `breakpoint_hit_addr` helper (which
    /// keys on a breakpoint map) so external tests can reach it
    /// through the re-exported `NativeDebugger` type.
    pub fn breakpoint_hit_addr(pc: u64, breakpoint_addrs: &[u64]) -> Option<u64> {
        let bps: BTreeMap<u64, Breakpoint> = breakpoint_addrs
            .iter()
            .map(|&addr| {
                (
                    addr,
                    Breakpoint {
                        original: Vec::new(),
                        inserted: true,
                        temporary: false,
                    },
                )
            })
            .collect();
        breakpoint_hit_addr(pc, &bps)
    }

    /// Spawn `exe`, grab its task port, freeze everything except a
    /// suspended main thread, and install the breakpoint exception
    /// port. `expected_base` is as on Linux (lowest segment VMA).
    pub fn launch(
        exe: &std::path::Path,
        args: &[String],
        expected_base: u64,
    ) -> Result<Self, String> {
        let mut child = Command::new(exe)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", exe.display()))?;
        let pid = child.id() as i32;
        let self_task = task_self();

        // Race note: the child runs until task_suspend below lands.
        let mut task: MachPort = MACH_PORT_NULL;
        let kr = unsafe { task_for_pid(self_task, pid, &mut task) };
        if kr != KERN_SUCCESS {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "task_for_pid({pid}) failed: kern_return 0x{:08X}. \
                 Getting a Mach task port for another process requires \
                 root, or a debugger entitlement on this binary \
                 (com.apple.security.cs.debugger / get-task-allow, e.g. \
                 `codesign -s - --entitlements <plist> <binary>`). \
                 SIP also blocks task ports for system/Apple binaries, \
                 and hardened targets may refuse debugging. A plain \
                 unsigned build normally fails here.",
                kr as u32
            ));
        }

        macro_rules! fail {
            ($msg:expr) => {{
                let msg: String = $msg;
                deallocate_self(task);
                let _ = child.kill();
                let _ = child.wait();
                return Err(msg);
            }};
        }

        if let Err(e) = check("task_suspend", unsafe { task_suspend(task) }) {
            fail!(format!("{e} (pid {pid})"));
        }

        let mut list_ptr: *mut MachPort = std::ptr::null_mut();
        let mut thread_count: u32 = 0;
        let kr = unsafe { task_threads(task, &mut list_ptr, &mut thread_count) };
        if kr != KERN_SUCCESS || thread_count == 0 || list_ptr.is_null() {
            if !list_ptr.is_null() {
                let _ = unsafe {
                    vm_deallocate(
                        self_task,
                        list_ptr as VmAddress,
                        thread_count as VmSize * std::mem::size_of::<MachPort>() as VmSize,
                    )
                };
            }
            fail!(kr_err("task_threads", kr));
        }
        let threads: Vec<MachPort> = (0..thread_count)
            .map(|i| unsafe { *list_ptr.add(i as usize) })
            .collect();
        let _ = unsafe {
            vm_deallocate(
                self_task,
                list_ptr as VmAddress,
                thread_count as VmSize * std::mem::size_of::<MachPort>() as VmSize,
            )
        };
        let main_thread = pick_main_thread(&threads);
        let frozen_threads: Vec<MachPort> = threads
            .iter()
            .copied()
            .filter(|&t| t != main_thread)
            .collect();

        // Exception port for EXC_BREAKPOINT (traps: int3/BRK, TF step).
        let mut exc_port: MachPort = MACH_PORT_NULL;
        let mut kr =
            unsafe { mach_port_allocate(self_task, MACH_PORT_RIGHT_RECEIVE, &mut exc_port) };
        if kr == KERN_SUCCESS {
            kr = unsafe {
                mach_port_insert_right(self_task, exc_port, exc_port, MACH_MSG_TYPE_MAKE_SEND)
            };
        }
        if kr == KERN_SUCCESS {
            kr = unsafe {
                task_set_exception_ports(
                    task,
                    EXC_MASK_BREAKPOINT,
                    exc_port,
                    EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES,
                    THREAD_STATE_FLAVOR,
                )
            };
        }
        if kr != KERN_SUCCESS {
            deallocate_self(exc_port);
            for &t in &threads {
                deallocate_self(t);
            }
            fail!(format!(
                "{}: installing the EXC_BREAKPOINT exception port failed; \
                 this needs the same task-port rights as task_for_pid",
                kr_err("task_set_exception_ports", kr)
            ));
        }

        let exc_state = Arc::new(ExcShared::new());
        let exc_shutdown = Arc::new(AtomicBool::new(false));
        let handle = {
            let shared = Arc::clone(&exc_state);
            let flag = Arc::clone(&exc_shutdown);
            thread::spawn(move || exception_thread_main(exc_port, shared, flag))
        };

        let mut dbg = Self {
            child: Some(child),
            pid,
            task,
            main_thread,
            frozen_threads,
            breakpoints: BTreeMap::new(),
            load_bias: 0,
            exe_path: exe.to_string_lossy().into_owned(),
            exited: None,
            hit_breakpoint: None,
            stepping_over: None,
            single_stepping: false,
            main_suspended: false,
            exception_held: false,
            task_suspended: true,
            exc_port,
            exc_state: Some(exc_state),
            exc_shutdown: Some(exc_shutdown),
            exc_thread: Some(handle),
        };

        // One extra suspend per thread, then task_resume: every thread
        // ends with exactly our suspend outstanding (main included),
        // i.e. launch returns stopped like the Linux exec stop.
        let kr = unsafe { thread_suspend(dbg.main_thread) };
        dbg.main_suspended = kr == KERN_SUCCESS;
        let mut still_frozen = Vec::new();
        for t in std::mem::take(&mut dbg.frozen_threads) {
            if unsafe { thread_suspend(t) } == KERN_SUCCESS {
                still_frozen.push(t);
            } else {
                deallocate_self(t);
            }
        }
        dbg.frozen_threads = still_frozen;

        let kr = unsafe { task_resume(task) };
        if kr != KERN_SUCCESS {
            dbg.detach();
            return Err(kr_err("task_resume", kr));
        }
        dbg.task_suspended = false;
        dbg.load_bias = dbg.compute_load_bias(expected_base);
        Ok(dbg)
    }

    /// Attach to the running process `pid` (`task_for_pid`) and
    /// return with its main thread stopped, as `launch` does.
    /// `expected_base` is as for `launch`.
    ///
    /// The accounting mirrors `launch`: `task_suspend` freezes the
    /// whole task, one extra `thread_suspend` per thread plus
    /// `task_resume` leaves exactly our suspend outstanding on every
    /// existing thread. So the accepted difference from `launch` is
    /// only the starting point: threads were already running (the
    /// main thread is stopped mid-execution wherever it was, not at
    /// an entry breakpoint), and the non-main threads of a
    /// pre-existing process stay frozen for the whole session,
    /// exactly like `launch`'s. They are resumed by `detach`/drop;
    /// the target itself is never killed there (no `Child` is
    /// owned). The task's `EXC_BREAKPOINT` port is replaced without
    /// saving any previous holder's port, again as in `launch`'s
    /// detach. The load bias reuses `compute_load_bias`, matching
    /// the `proc_pidpath` exe path in the dyld image list; if that
    /// path is unavailable the bias falls back to its 0.
    pub fn attach(pid: i32, expected_base: u64) -> Result<Self, String> {
        if pid <= 0 {
            return Err(format!("invalid pid {pid}"));
        }
        let self_task = task_self();
        let mut task: MachPort = MACH_PORT_NULL;
        let kr = unsafe { task_for_pid(self_task, pid, &mut task) };
        if kr != KERN_SUCCESS {
            return Err(format!(
                "task_for_pid({pid}) failed: kern_return 0x{:08X}. \
                 Getting a Mach task port for another process requires \
                 root, or a debugger entitlement on this binary \
                 (com.apple.security.cs.debugger / get-task-allow, e.g. \
                 `codesign -s - --entitlements <plist> <binary>`). \
                 SIP also blocks task ports for system/Apple binaries, \
                 and hardened targets may refuse debugging. A plain \
                 unsigned build normally fails here.",
                kr as u32
            ));
        }

        if let Err(e) = check("task_suspend", unsafe { task_suspend(task) }) {
            deallocate_self(task);
            return Err(format!("{e} (pid {pid})"));
        }
        // The whole task is suspended by us from here on: every early
        // return must `task_resume` before dropping the task port, so
        // a failed attach never leaves the pre-existing target frozen.
        let exe_path = pid_exe_path(pid);

        let mut list_ptr: *mut MachPort = std::ptr::null_mut();
        let mut thread_count: u32 = 0;
        let kr = unsafe { task_threads(task, &mut list_ptr, &mut thread_count) };
        if kr != KERN_SUCCESS || thread_count == 0 || list_ptr.is_null() {
            if !list_ptr.is_null() {
                let _ = unsafe {
                    vm_deallocate(
                        self_task,
                        list_ptr as VmAddress,
                        thread_count as VmSize * std::mem::size_of::<MachPort>() as VmSize,
                    )
                };
            }
            let _ = unsafe { task_resume(task) };
            deallocate_self(task);
            return Err(if kr == KERN_SUCCESS {
                format!("task_threads({pid}) returned no threads")
            } else {
                kr_err("task_threads", kr)
            });
        }
        let threads: Vec<MachPort> = (0..thread_count)
            .map(|i| unsafe { *list_ptr.add(i as usize) })
            .collect();
        let _ = unsafe {
            vm_deallocate(
                self_task,
                list_ptr as VmAddress,
                thread_count as VmSize * std::mem::size_of::<MachPort>() as VmSize,
            )
        };
        let main_thread = pick_main_thread(&threads);
        let frozen_threads: Vec<MachPort> = threads
            .iter()
            .copied()
            .filter(|&t| t != main_thread)
            .collect();

        // Exception port for EXC_BREAKPOINT, as in `launch`.
        let mut exc_port: MachPort = MACH_PORT_NULL;
        let mut kr =
            unsafe { mach_port_allocate(self_task, MACH_PORT_RIGHT_RECEIVE, &mut exc_port) };
        if kr == KERN_SUCCESS {
            kr = unsafe {
                mach_port_insert_right(self_task, exc_port, exc_port, MACH_MSG_TYPE_MAKE_SEND)
            };
        }
        if kr == KERN_SUCCESS {
            kr = unsafe {
                task_set_exception_ports(
                    task,
                    EXC_MASK_BREAKPOINT,
                    exc_port,
                    EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES,
                    THREAD_STATE_FLAVOR,
                )
            };
        }
        if kr != KERN_SUCCESS {
            deallocate_self(exc_port);
            for &t in &threads {
                deallocate_self(t);
            }
            let _ = unsafe { task_resume(task) };
            deallocate_self(task);
            return Err(format!(
                "{}: installing the EXC_BREAKPOINT exception port failed; \
                 this needs the same task-port rights as task_for_pid",
                kr_err("task_set_exception_ports", kr)
            ));
        }

        let exc_state = Arc::new(ExcShared::new());
        let exc_shutdown = Arc::new(AtomicBool::new(false));
        let handle = {
            let shared = Arc::clone(&exc_state);
            let flag = Arc::clone(&exc_shutdown);
            thread::spawn(move || exception_thread_main(exc_port, shared, flag))
        };

        let mut dbg = Self {
            child: None,
            pid,
            task,
            main_thread,
            frozen_threads,
            breakpoints: BTreeMap::new(),
            load_bias: 0,
            exe_path,
            exited: None,
            hit_breakpoint: None,
            stepping_over: None,
            single_stepping: false,
            main_suspended: false,
            exception_held: false,
            task_suspended: true,
            exc_port,
            exc_state: Some(exc_state),
            exc_shutdown: Some(exc_shutdown),
            exc_thread: Some(handle),
        };

        // Same suspend accounting as `launch`: one extra suspend per
        // thread, then `task_resume` leaves every thread stopped by
        // exactly our suspend.
        let kr = unsafe { thread_suspend(dbg.main_thread) };
        dbg.main_suspended = kr == KERN_SUCCESS;
        let mut still_frozen = Vec::new();
        for t in std::mem::take(&mut dbg.frozen_threads) {
            if unsafe { thread_suspend(t) } == KERN_SUCCESS {
                still_frozen.push(t);
            } else {
                deallocate_self(t);
            }
        }
        dbg.frozen_threads = still_frozen;

        let kr = unsafe { task_resume(task) };
        if kr != KERN_SUCCESS {
            dbg.detach();
            return Err(kr_err("task_resume", kr));
        }
        dbg.task_suspended = false;
        dbg.load_bias = dbg.compute_load_bias(expected_base);
        Ok(dbg)
    }

    /// Best-effort load bias from TASK_DYLD_INFO: walk
    /// `dyld_all_image_infos` (prefix layout: version, count, array
    /// pointer; entries of {#load address, path ptr, mod time}) and
    /// match our exe path by basename. Any failure yields 0.
    fn compute_load_bias(&self, expected_base: u64) -> u64 {
        let mut info = [0u32; 8];
        let mut count: u32 = 6; // 3 pointers
        let kr = unsafe { task_info(self.task, TASK_DYLD_INFO, info.as_mut_ptr(), &mut count) };
        if kr != KERN_SUCCESS || count < 2 {
            return 0;
        }
        let all_images = (info[0] as u64) | ((info[1] as u64) << 32);
        if all_images == 0 {
            return 0;
        }
        let Some(hdr) = self.read_memory(all_images, 16).ok() else {
            return 0;
        };
        if hdr.len() < 16 {
            return 0;
        }
        let image_count = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let array_ptr = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        if image_count == 0 || image_count > 1024 || array_ptr == 0 {
            return 0;
        }
        let want = file_name(&self.exe_path).to_string();
        for i in 0..image_count as u64 {
            let Some(entry_addr) = array_ptr.checked_add(i * 24) else {
                return 0;
            };
            let Ok(entry) = self.read_memory(entry_addr, 24) else {
                continue;
            };
            if entry.len() < 24 {
                continue;
            }
            let load_addr = u64::from_le_bytes(entry[0..8].try_into().unwrap());
            let path_ptr = u64::from_le_bytes(entry[8..16].try_into().unwrap());
            if path_ptr == 0 {
                continue;
            }
            let Ok(bytes) = self.read_memory(path_ptr, 512) else {
                continue;
            };
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            let path = String::from_utf8_lossy(&bytes[..end]).into_owned();
            if path == self.exe_path || file_name(&path) == want {
                return load_addr.wrapping_sub(expected_base & !0xfff);
            }
        }
        0
    }

    pub fn runtime_addr(&self, static_addr: u64) -> u64 {
        static_addr.wrapping_add(self.load_bias)
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Main thread only: threads created after launch are not
    /// tracked, and `main_thread` is a Mach port, not a kernel tid,
    /// so the sole entry is the pid fallback.
    pub fn threads(&self) -> Vec<i32> {
        vec![self.pid()]
    }

    /// Pid fallback: only the main thread is debugged, so it is
    /// always the current thread.
    pub fn current_tid(&self) -> i32 {
        self.pid()
    }

    /// Always false: selection is unsupported (main thread only).
    pub fn select_thread(&mut self, _tid: i32) -> bool {
        false
    }

    pub fn is_exited(&self) -> bool {
        self.exited.is_some()
    }

    // -- raw Mach state helpers -----------------------------------------

    fn get_raw_state(&self) -> Result<RawThreadState, String> {
        if cfg!(not(any(target_arch = "x86_64", target_arch = "aarch64"))) {
            return Err(format!(
                "unsupported macOS architecture {} for the Mach debugger",
                std::env::consts::ARCH
            ));
        }
        let mut state = RawThreadState::default();
        let mut count = (std::mem::size_of::<RawThreadState>() / 4) as u32;
        let kr = unsafe {
            thread_get_state(
                self.main_thread,
                THREAD_STATE_FLAVOR,
                &mut state as *mut RawThreadState as *mut u32,
                &mut count,
            )
        };
        check("thread_get_state", kr)?;
        Ok(state)
    }

    fn set_raw_state(&self, state: &RawThreadState) -> Result<(), String> {
        if cfg!(not(any(target_arch = "x86_64", target_arch = "aarch64"))) {
            return Err(format!(
                "unsupported macOS architecture {} for the Mach debugger",
                std::env::consts::ARCH
            ));
        }
        let count = (std::mem::size_of::<RawThreadState>() / 4) as u32;
        let kr = unsafe {
            thread_set_state(
                self.main_thread,
                THREAD_STATE_FLAVOR,
                state as *const RawThreadState as *const u32,
                count,
            )
        };
        check("thread_set_state", kr)
    }

    fn set_tf(&self, enable: bool) -> Result<(), String> {
        let mut raw = self.get_raw_state()?;
        raw_set_tf(&mut raw, enable);
        self.set_raw_state(&raw)
    }

    fn modify_pc(&self, pc: u64) -> Result<(), String> {
        let mut raw = self.get_raw_state()?;
        raw_set_pc(&mut raw, pc);
        self.set_raw_state(&raw)
    }

    fn ack_pending(&self) {
        if let Some(shared) = &self.exc_state {
            shared.ack();
        }
    }

    fn shutdown_exc_receiver(&mut self) {
        if let Some(flag) = &self.exc_shutdown {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(shared) = &self.exc_state {
            shared.shutdown();
        }
        if let Some(handle) = self.exc_thread.take() {
            let _ = handle.join();
        }
    }

    /// Suspend the main thread while the kernel still holds it in an
    /// exception, so acking the exception leaves it stopped (our
    /// suspend count keeps it there). Unverified ordering; if the
    /// suspend fails the thread runs on ack and we say so via
    /// `main_suspended == false`.
    fn suspend_before_ack(&mut self) {
        let kr = unsafe { thread_suspend(self.main_thread) };
        self.main_suspended = kr == KERN_SUCCESS;
    }

    fn poll_exit(&self) -> Result<Option<i32>, String> {
        if self.pid <= 0 {
            return Ok(None);
        }
        if self.child.is_none() {
            // Attached targets are not our children, so `waitpid`
            // fails ECHILD at once (which the loop below would read
            // as exited): poll existence instead. EPERM means the
            // pid exists but is another user's; a zombie whose
            // parent has not reaped it still reads as alive.
            if unsafe { kill(self.pid, 0) } == -1 && errno() == ESRCH {
                return Ok(Some(0));
            }
            return Ok(None);
        }
        loop {
            let mut status: c_int = 0;
            let rc = unsafe { waitpid(self.pid, &mut status, WNOHANG) };
            if rc == self.pid {
                if (status & 0x7f) == 0 {
                    return Ok(Some((status >> 8) & 0xff));
                }
                return Ok(Some(-(status & 0x7f)));
            }
            if rc == 0 {
                return Ok(None);
            }
            let e = errno();
            if e == EINTR {
                continue;
            }
            if e == ECHILD {
                return Ok(Some(0)); // already reaped elsewhere
            }
            return Ok(None); // best effort: other errors look like "running"
        }
    }

    fn release_exc_on_exit(&mut self) {
        self.ack_pending();
        self.shutdown_exc_receiver();
        self.exception_held = false;
        self.hit_breakpoint = None;
        self.stepping_over = None;
        self.single_stepping = false;
    }

    fn exc_poll(&self, shared: &Arc<ExcShared>) -> ExcPoll {
        let mut st = lock_mutex(&shared.state);
        loop {
            match *st {
                ExcState::Pending { .. } => return ExcPoll::Pending,
                ExcState::Shutdown => return ExcPoll::Shutdown,
                _ => {
                    let (g, timed_out) =
                        wait_condvar_timeout(&shared.got, st, Duration::from_millis(5));
                    st = g;
                    if timed_out {
                        return match *st {
                            ExcState::Pending { .. } => ExcPoll::Pending,
                            ExcState::Shutdown => ExcPoll::Shutdown,
                            _ => ExcPoll::Timeout,
                        };
                    }
                }
            }
        }
    }

    /// Block until the next breakpoint/step trap or child exit.
    /// Polls exit on a 5 ms condvar timeout; traps arrive on the
    /// exception port. Assumes no stale pending exception (callers
    /// ack a held one before waiting for the next).
    fn wait_for_stop(&mut self) -> Result<DebugEvent, String> {
        if let Some(code) = self.exited {
            return Ok(DebugEvent::Exited(code));
        }
        let Some(shared) = self.exc_state.clone() else {
            return Err("Mach exception port is not installed".to_string());
        };
        loop {
            if let Some(code) = self.poll_exit()? {
                self.exited = Some(code);
                self.release_exc_on_exit();
                return Ok(DebugEvent::Exited(code));
            }
            match self.exc_poll(&shared) {
                ExcPoll::Pending => return self.handle_exception_trap(),
                ExcPoll::Shutdown => return Err("Mach exception receiver shut down".to_string()),
                ExcPoll::Timeout => continue,
            }
        }
    }

    fn reinsert_breakpoint(&mut self, at: u64) {
        if self.breakpoints.contains_key(&at) {
            let _ = self.insert_byte(at);
            if let Some(bp) = self.breakpoints.get_mut(&at) {
                bp.inserted = true;
            }
        }
    }

    /// Handle the pending EXC_BREAKPOINT the receiver is holding.
    /// Breakpoint hits are left unacked (thread stays kernel-held);
    /// step/unknown traps are suspended-then-acked so the thread
    /// remains stopped on return.
    fn handle_exception_trap(&mut self) -> Result<DebugEvent, String> {
        let raw = match self.get_raw_state() {
            Ok(r) => r,
            Err(e) => {
                // Release the held thread rather than wedge it in the
                // kernel with no reply coming.
                self.ack_pending();
                self.exception_held = false;
                return Err(e);
            }
        };
        let pc = raw_pc(&raw);
        let hit_addr = breakpoint_hit_addr(pc, &self.breakpoints);
        let stepping_over_at = self.stepping_over;

        // Executed the stepped-over instruction and landed on a
        // different breakpoint: put the stepped-over byte back first.
        if stepping_over_at.is_some() && hit_addr.is_some() && hit_addr != stepping_over_at {
            let at = stepping_over_at.unwrap();
            self.stepping_over = None;
            self.reinsert_breakpoint(at);
        }

        if let Some(at) = hit_addr {
            if self.stepping_over != Some(at) {
                if let Some(original) = self.breakpoints.get(&at).map(|bp| bp.original.clone()) {
                    let _ = self.restore_byte(at, &original);
                    if let Some(bp) = self.breakpoints.get_mut(&at) {
                        bp.inserted = false;
                    }
                }
                self.exception_held = true;
                self.modify_pc(at)?;
                self.hit_breakpoint = Some(at);
                self.stepping_over = None;
                self.single_stepping = false;
                // Deliberately no ack: the thread stays held in the
                // exception while the caller inspects it. The next
                // resume acks via step_over_hit_breakpoint.
                return Ok(DebugEvent::Stopped {
                    reason: format!("breakpoint at 0x{at:X}"),
                });
            }
        }

        if self.stepping_over.is_some() || self.single_stepping {
            let over_at = self.stepping_over.take();
            self.single_stepping = false;
            let _ = self.set_tf(false);
            if let Some(at) = over_at {
                self.reinsert_breakpoint(at);
            }
            self.suspend_before_ack();
            self.ack_pending();
            self.exception_held = false;
            return Ok(DebugEvent::Stopped {
                reason: if over_at.is_some() {
                    "stepped over breakpoint".to_string()
                } else {
                    "single step".to_string()
                },
            });
        }

        // Trap with no matching software breakpoint (target's own
        // BRK/assert, or a stray TF trap): stop the same way.
        let _ = self.set_tf(false);
        self.suspend_before_ack();
        self.ack_pending();
        self.exception_held = false;
        Ok(DebugEvent::Stopped {
            reason: "breakpoint trap (no matching software breakpoint)".to_string(),
        })
    }

    /// Execute the original instruction under a hit breakpoint:
    /// arm TF (no-op on ARM64), ack the held exception so it runs,
    /// and wait for the step trap, which suspends+acks (stopped,
    /// byte reinserted) inside `handle_exception_trap`.
    fn step_over_hit_breakpoint(&mut self) -> Result<DebugEvent, String> {
        let Some(at) = self.hit_breakpoint.take() else {
            return Err("internal: no hit breakpoint to step over".to_string());
        };
        self.stepping_over = Some(at);
        self.single_stepping = true;
        if let Err(e) = self.set_tf(true) {
            self.stepping_over = None;
            self.single_stepping = false;
            return Err(e);
        }
        self.ack_pending();
        self.wait_for_stop()
    }

    fn resume_main(&mut self) -> Result<(), String> {
        if self.main_suspended {
            check("thread_resume", unsafe { thread_resume(self.main_thread) })?;
            self.main_suspended = false;
        }
        Ok(())
    }

    pub fn continue_(&mut self) -> Result<DebugEvent, String> {
        if let Some(code) = self.exited {
            return Ok(DebugEvent::Exited(code));
        }
        if self.task == MACH_PORT_NULL {
            return Err("debugger is detached".to_string());
        }
        if self.exception_held {
            if self.hit_breakpoint.is_some() {
                match self.step_over_hit_breakpoint()? {
                    DebugEvent::Exited(code) => return Ok(DebugEvent::Exited(code)),
                    DebugEvent::Stopped { .. } => {}
                }
            } else {
                // Held unknown trap (defensive; normally acked in
                // handle_exception_trap): clear TF and let it run.
                let _ = self.set_tf(false);
                self.ack_pending();
                self.exception_held = false;
                self.stepping_over = None;
                self.single_stepping = false;
            }
        }
        self.resume_main()?;
        self.wait_for_stop()
    }

    pub fn step_into(&mut self) -> Result<DebugEvent, String> {
        if let Some(code) = self.exited {
            return Ok(DebugEvent::Exited(code));
        }
        if self.task == MACH_PORT_NULL {
            return Err("debugger is detached".to_string());
        }
        if self.exception_held {
            if self.hit_breakpoint.is_some() {
                // Executing the breakpoint's instruction is the step
                // (same semantics as the Linux backend).
                return self.step_over_hit_breakpoint();
            }
            self.stepping_over = None;
            self.single_stepping = true;
            if let Err(e) = self.set_tf(true) {
                self.single_stepping = false;
                return Err(e);
            }
            self.ack_pending();
            self.exception_held = false;
            return self.wait_for_stop();
        }
        if !self.main_suspended {
            return Err("target is running; stop it before stepping".to_string());
        }
        self.single_stepping = true;
        if let Err(e) = self.set_tf(true) {
            self.single_stepping = false;
            return Err(e);
        }
        self.resume_main()?;
        self.wait_for_stop()
    }

    pub fn step_over(&mut self) -> Result<DebugEvent, String> {
        #[cfg(target_arch = "x86_64")]
        {
            if self.exited.is_none() {
                if let Ok(regs) = self.registers() {
                    let rip = regs.rip;
                    let code = self.read_memory(rip, 16).unwrap_or_default();
                    if let Some(d) = crate::isa::x86_64::decode(&code, rip) {
                        if d.kind == crate::model::InstrKind::Call {
                            let after = rip + d.len as u64;
                            self.set_temp_breakpoint(after);
                            let ev = self.continue_();
                            self.remove_temp_breakpoint(after);
                            return ev;
                        }
                    }
                }
            }
        }
        // ARM64: no instruction-length decode here; step_into is the
        // documented approximation (and itself approximate, see header).
        self.step_into()
    }

    pub fn step_out(&mut self) -> Result<DebugEvent, String> {
        if self.exited.is_none() {
            if let Ok(regs) = self.registers() {
                let ret = self.read_memory(regs.rsp, 8).unwrap_or_default();
                if ret.len() == 8 {
                    let addr = u64::from_le_bytes(ret.try_into().unwrap());
                    self.set_temp_breakpoint(addr);
                    let ev = self.continue_();
                    self.remove_temp_breakpoint(addr);
                    return ev;
                }
            }
        }
        self.step_into()
    }

    fn set_temp_breakpoint(&mut self, runtime_addr: u64) {
        if self.breakpoints.contains_key(&runtime_addr) {
            return;
        }
        if let Ok(original) = self.read_memory(runtime_addr, BP_BYTES.len()) {
            if original.len() != BP_BYTES.len() {
                return;
            }
            if self.insert_byte(runtime_addr).is_ok() {
                self.breakpoints.insert(
                    runtime_addr,
                    Breakpoint {
                        original,
                        inserted: true,
                        temporary: true,
                    },
                );
            }
        }
    }

    fn remove_temp_breakpoint(&mut self, runtime_addr: u64) {
        if let Some(bp) = self.breakpoints.get(&runtime_addr).cloned() {
            if bp.temporary {
                if bp.inserted {
                    let _ = self.restore_byte(runtime_addr, &bp.original);
                }
                self.breakpoints.remove(&runtime_addr);
            }
        }
        if self.hit_breakpoint == Some(runtime_addr) {
            self.hit_breakpoint = None;
        }
    }

    fn insert_byte(&self, addr: u64) -> Result<(), String> {
        self.write_memory(addr, BP_BYTES)
    }

    fn restore_byte(&self, addr: u64, original: &[u8]) -> Result<(), String> {
        self.write_memory(addr, original)
    }

    pub fn set_breakpoint(&mut self, runtime_addr: u64) -> Result<(), String> {
        if self.breakpoints.contains_key(&runtime_addr) {
            return Ok(());
        }
        let original = self.read_memory(runtime_addr, BP_BYTES.len())?;
        if original.len() != BP_BYTES.len() {
            return Err(format!(
                "short read at 0x{runtime_addr:X} setting breakpoint"
            ));
        }
        self.insert_byte(runtime_addr)?;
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

    /// Conditional breakpoints are not evaluated by the macOS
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
                let _ = self.restore_byte(runtime_addr, &bp.original);
            }
            if self.hit_breakpoint == Some(runtime_addr) {
                self.hit_breakpoint = None;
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
        let raw = self.get_raw_state()?;
        Ok(raw_to_registers(&raw))
    }

    pub fn set_register(&mut self, name: &str, value: u64) -> Result<(), String> {
        let mut raw = self.get_raw_state()?;
        let mut regs = raw_to_registers(&raw);
        if !regs.set(name, value) {
            return Err(format!("unknown register {name}"));
        }
        apply_registers(&mut raw, &regs);
        self.set_raw_state(&raw)
    }

    pub fn read_memory(&self, addr: u64, len: usize) -> Result<Vec<u8>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if self.task == MACH_PORT_NULL {
            return Err("debugger is detached".to_string());
        }
        let mut out = vec![0u8; len];
        let mut out_size: VmSize = 0;
        let kr = unsafe {
            vm_read_overwrite(
                self.task,
                addr,
                len as VmSize,
                out.as_mut_ptr() as VmAddress,
                &mut out_size,
            )
        };
        check("vm_read_overwrite", kr).map_err(|e| format!("read 0x{addr:X}: {e}"))?;
        // Short count means the range ran into an unmapped page;
        // return what was copied (stack() tolerates short reads).
        out.truncate(out_size.min(len as VmSize) as usize);
        Ok(out)
    }

    /// Write via mach_vm_protect(RWX|COPY) + vm_write + restore RX.
    /// Needed because text pages are not writable as mapped.
    fn write_memory(&self, addr: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        if self.task == MACH_PORT_NULL {
            return Err("debugger is detached".to_string());
        }
        if data.len() > u32::MAX as usize {
            return Err("write too large".to_string());
        }
        let page = page_size();
        let mask = !(page - 1);
        let start = addr & mask;
        let end = addr
            .checked_add(data.len() as u64)
            .ok_or_else(|| "address overflow in write".to_string())?;
        let end_aligned = end
            .checked_add(page - 1)
            .ok_or_else(|| "address overflow in write".to_string())?
            & mask;
        let range = end_aligned - start;
        let kr = unsafe {
            mach_vm_protect(
                self.task,
                start,
                range,
                1,
                VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY,
            )
        };
        if kr != KERN_SUCCESS {
            return Err(format!(
                "{}: making 0x{start:X} writable for patching failed \
                 (text protection, SIP, or hardened target?)",
                kr_err("mach_vm_protect", kr)
            ));
        }
        let kr_write = unsafe {
            vm_write(
                self.task,
                addr,
                data.as_ptr() as VmAddress,
                data.len() as u32,
            )
        };
        let _ =
            unsafe { mach_vm_protect(self.task, start, range, 1, VM_PROT_READ | VM_PROT_EXECUTE) };
        check("vm_write", kr_write).map_err(|e| format!("write 0x{addr:X}: {e}"))?;
        #[cfg(target_arch = "aarch64")]
        unsafe {
            sys_dcache_flush(addr as *mut c_void, data.len() as u64);
            sys_icache_invalidate(addr as *mut c_void, data.len() as u64);
        }
        Ok(())
    }

    /// Stack qwords starting at SP: (address, value) pairs.
    pub fn stack(&self, count: usize) -> Vec<(u64, u64)> {
        let Ok(regs) = self.registers() else {
            return Vec::new();
        };
        let Some(bytes_len) = count.checked_mul(8) else {
            return Vec::new();
        };
        match self.read_memory(regs.rsp, bytes_len) {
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

    /// Same frame-pointer unwinding contract as the Linux backend;
    /// on ARM64 `rbp` here is fp/x29 and the chain layout matches.
    /// `max_frames` is clamped to `MAX_STACK_FRAMES`.
    pub fn unwind_frames(&self, max_frames: usize) -> Vec<FrameInfo> {
        if max_frames == 0 {
            return Vec::new();
        }
        let max_frames = max_frames.min(super::MAX_STACK_FRAMES);
        let Ok(regs) = self.registers() else {
            return Vec::new();
        };
        let mut frames = vec![FrameInfo {
            rip: regs.rip,
            rsp: regs.rsp,
            rbp: regs.rbp,
            func_addr: None,
        }];
        let mut rbp = regs.rbp;
        while frames.len() < max_frames {
            let Some((next_rbp, return_addr)) = next_frame(rbp, |addr| {
                let bytes = self.read_memory(addr, 8).ok()?;
                if bytes.len() != 8 {
                    return None;
                }
                Some(u64::from_le_bytes(bytes.try_into().unwrap()))
            }) else {
                break;
            };
            frames.push(FrameInfo {
                rip: return_addr,
                rsp: rbp.wrapping_add(16),
                rbp: next_rbp,
                func_addr: None,
            });
            rbp = next_rbp;
        }
        frames
    }

    pub fn detach(&mut self) {
        if self.child.is_none() && self.task == MACH_PORT_NULL {
            return;
        }
        // Stop the main thread if it is free-running so breakpoint
        // bytes can be restored without racing instruction fetch.
        if self.exited.is_none()
            && !self.main_suspended
            && !self.exception_held
            && self.main_thread != MACH_PORT_NULL
        {
            if unsafe { thread_suspend(self.main_thread) } == KERN_SUCCESS {
                self.main_suspended = true;
            }
        }
        let addrs: Vec<u64> = self.breakpoints.keys().copied().collect();
        for addr in addrs {
            if let Some(bp) = self.breakpoints.get(&addr).cloned() {
                if bp.inserted {
                    let _ = self.restore_byte(addr, &bp.original);
                }
            }
        }
        if self.exception_held {
            let _ = self.set_tf(false);
            self.ack_pending();
            self.exception_held = false;
            self.hit_breakpoint = None;
            self.stepping_over = None;
            self.single_stepping = false;
        }
        // Hand breakpoint exceptions back to the default handler
        // before tearing the receiver down.
        if self.task != MACH_PORT_NULL && self.exc_port != MACH_PORT_NULL {
            let _ = unsafe {
                task_set_exception_ports(
                    self.task,
                    EXC_MASK_BREAKPOINT,
                    MACH_PORT_NULL,
                    EXCEPTION_DEFAULT,
                    THREAD_STATE_NONE,
                )
            };
        }
        self.shutdown_exc_receiver();
        if self.exc_port != MACH_PORT_NULL {
            deallocate_self(self.exc_port);
            self.exc_port = MACH_PORT_NULL;
        }
        self.exc_state = None;
        self.exc_shutdown = None;
        if self.main_thread != MACH_PORT_NULL {
            if self.main_suspended && self.exited.is_none() {
                let _ = unsafe { thread_resume(self.main_thread) };
            }
            deallocate_self(self.main_thread);
            self.main_thread = MACH_PORT_NULL;
            self.main_suspended = false;
        }
        for t in std::mem::take(&mut self.frozen_threads) {
            if self.exited.is_none() {
                let _ = unsafe { thread_resume(t) };
            }
            deallocate_self(t);
        }
        if self.task_suspended && self.task != MACH_PORT_NULL {
            let _ = unsafe { task_resume(self.task) };
            self.task_suspended = false;
        }
        if self.task != MACH_PORT_NULL {
            deallocate_self(self.task);
            self.task = MACH_PORT_NULL;
        }
        // Mirror the Linux detach: the child does not survive detach.
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Debugger {
    fn drop(&mut self) {
        // `attach` owns no `Child` but holds a task port and frozen
        // threads: detach (which resumes the target and, with no
        // child, does not kill it) instead of only stopping the
        // receiver and leaving the target suspended forever.
        if self.child.is_some() || self.task != MACH_PORT_NULL {
            self.detach();
        } else {
            self.shutdown_exc_receiver();
        }
    }
}

/// Headless session used by `--debug-run` (same shape as Linux).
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
