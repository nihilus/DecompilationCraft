//! Ignored Linux ptrace syscall-stepping integration tests
//! (x86_64): compile a small freestanding program whose
//! `write_wrapper` issues a raw `write(1, "hi\n", 3)` syscall and
//! whose exit is a raw `exit(42)` syscall, launch it under
//! `NativeDebugger`, and assert that `step_into` from the `syscall`
//! instruction makes progress to `Exited(42)` (no stop stuck at the
//! same rip) and that `step_over` of the call to `write_wrapper`
//! lands after the call with the syscall inside already executed.
//!
//! Freestanding (`-nostdlib -static`) keeps the step counts small
//! and deterministic: launch stops at `_start` (this program's
//! entry point, in place of `main`), and the only syscalls are the
//! two in the wrappers below - no loader/libc startup to step
//! through, and the `syscall` bytes live in the executable itself
//! at an `nm`-addressable site.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use decompilation_craft::debugger::{DebugEvent, NativeDebugger};
use std::process::{Command, Stdio};

const C_SOURCE: &str = r#"
static const char msg[] = "hi\n";

__attribute__((noinline)) void write_wrapper(void) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(1L), "D"(1L), "S"(msg), "d"(3L)
                     : "rcx", "r11", "memory");
    (void)ret;
}

__attribute__((noinline)) void do_exit(void) {
    __asm__ volatile("syscall" :: "a"(60L), "D"(42L) : "rcx", "r11", "memory");
    __builtin_unreachable();
}

void _start(void) {
    write_wrapper();
    do_exit();
}
"#;

fn gcc_ok() -> bool {
    Command::new("gcc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Compile the freestanding debuggee into a fresh temp dir.
/// Returns `(dir, exe)`, or `None` when gcc is unavailable.
fn compile_syscall_prog(label: &str) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    if !gcc_ok() {
        return None;
    }
    let tmp = std::env::temp_dir().join(format!(
        "decompcraft-syscall-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create temp dir");
    let src = tmp.join("syscall_step.c");
    let exe = tmp.join("syscall_step");
    std::fs::write(&src, C_SOURCE).expect("write C source");
    let compile = Command::new("gcc")
        .args([
            "-O0",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-fno-stack-protector",
            "-o",
        ])
        .arg(&exe)
        .arg(&src)
        .output()
        .expect("spawn gcc");
    assert!(
        compile.status.success(),
        "gcc compile failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    Some((tmp, exe))
}

/// Static address of `name` from `nm` output, `None` if nm is
/// unavailable or the symbol is not found.
fn symbol_addr(exe: &std::path::Path, name: &str) -> Option<u64> {
    let out = Command::new("nm").arg(exe).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(addr) = parts.next() else { continue };
        let Some(_kind) = parts.next() else { continue };
        if parts.next() == Some(name) {
            if let Ok(addr) = u64::from_str_radix(addr, 16) {
                return Some(addr);
            }
        }
    }
    None
}

fn launch(exe: &std::path::Path) -> NativeDebugger {
    // -no-pie: lowest load segment is at 0x400000, so the bias is 0
    // and nm's static addresses are the runtime addresses.
    NativeDebugger::launch(exe, &[], 0x400000).expect("launch under ptrace")
}

fn stop_reason(ev: &DebugEvent) -> &str {
    match ev {
        DebugEvent::Stopped { reason } => reason,
        DebugEvent::Exited(code) => panic!("expected a stop, child exited ({code})"),
    }
}

/// Bytes at `rip`: is the instruction there a `syscall` (0F 05)?
fn at_syscall_insn(dbg: &NativeDebugger, rip: u64) -> bool {
    matches!(dbg.read_memory(rip, 2).ok().as_deref(), Some([0x0f, 0x05]))
}

fn cleanup(tmp: &std::path::Path) {
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
#[ignore = "needs ptrace + gcc + nm"]
fn step_into_through_syscall_reaches_exit() {
    let Some((tmp, exe)) = compile_syscall_prog("stepinto") else {
        return;
    };
    if symbol_addr(&exe, "write_wrapper").is_none() {
        cleanup(&tmp);
        return;
    }
    let mut dbg = launch(&exe);

    // Single-step from the entry stop all the way out: the step
    // trap after each `syscall` must land on the next instruction,
    // never loop back onto the same rip. Record the rip at every
    // stop and fail if the syscall instruction is stopped on
    // three times in a row (the enter-stop misclassification this
    // guards against).
    let mut rips: Vec<u64> = Vec::new();
    let mut saw_syscall = false;
    let mut exited = None;
    for _ in 0..10_000 {
        match dbg.step_into().expect("step_into") {
            DebugEvent::Stopped { .. } => {}
            DebugEvent::Exited(code) => {
                exited = Some(code);
                break;
            }
        }
        let rip = dbg.registers().expect("registers at step stop").rip;
        if at_syscall_insn(&dbg, rip) {
            saw_syscall = true;
        }
        rips.push(rip);
        let same_run = rips.iter().rev().take_while(|&&r| r == rip).count();
        assert!(
            same_run < 3 || !at_syscall_insn(&dbg, rip),
            "step_into stuck at syscall rip 0x{rip:X} for {same_run} stops: {rips:#X?}"
        );
    }
    assert_eq!(exited, Some(42), "debuggee must exit 42 within 10000 steps");
    assert!(saw_syscall, "never stopped on a syscall instruction");
    assert!(
        rips.len() >= 2,
        "step_into must stop repeatedly before exit, got stops: {rips:#X?}"
    );
    dbg.detach();
    cleanup(&tmp);
}

#[test]
#[ignore = "needs ptrace + gcc + nm"]
fn step_over_call_containing_syscall() {
    let Some((tmp, exe)) = compile_syscall_prog("stepover") else {
        return;
    };
    let (Some(start), Some(wrapper)) = (
        symbol_addr(&exe, "_start"),
        symbol_addr(&exe, "write_wrapper"),
    ) else {
        cleanup(&tmp);
        return;
    };
    let mut dbg = launch(&exe);
    let start = dbg.runtime_addr(start);
    let wrapper = dbg.runtime_addr(wrapper);

    // Break at the entry point and continue to it.
    dbg.set_breakpoint(start).expect("set breakpoint at _start");
    let ev = dbg.continue_().expect("continue to _start");
    assert!(
        stop_reason(&ev).contains("breakpoint"),
        "expected breakpoint stop at _start, got: {ev:?}"
    );
    assert_eq!(dbg.registers().expect("registers").rip, start);

    // Step until rip is on the direct `call write_wrapper`
    // (E8 rel32) in _start; that call's body holds the syscall.
    let mut call_rip = None;
    for _ in 0..1_000 {
        let rip = dbg.registers().expect("registers").rip;
        if let Ok(bytes) = dbg.read_memory(rip, 5) {
            if bytes[0] == 0xe8 {
                let rel = i32::from_le_bytes(bytes[1..5].try_into().unwrap()) as i64;
                if (rip as i64 + 5 + rel) as u64 == wrapper {
                    call_rip = Some(rip);
                    break;
                }
            }
        }
        match dbg.step_into().expect("step_into towards call") {
            DebugEvent::Stopped { .. } => {}
            DebugEvent::Exited(code) => {
                cleanup(&tmp);
                panic!("debuggee exited ({code}) before the wrapper call");
            }
        }
    }
    let call_rip = call_rip.expect("call to write_wrapper not found by stepping");

    // Step over the call: the wrapper (syscall included) runs to
    // its ret and the stop lands on the instruction after the call.
    let ev = dbg.step_over().expect("step_over wrapper call");
    match &ev {
        DebugEvent::Stopped { .. } => {}
        DebugEvent::Exited(code) => {
            cleanup(&tmp);
            panic!("step_over exited ({code}) instead of landing after the call");
        }
    }
    assert_eq!(
        dbg.registers().expect("registers after step_over").rip,
        call_rip + 5,
        "step_over must land after the wrapper call"
    );

    match dbg.continue_().expect("continue to exit") {
        DebugEvent::Exited(code) => assert_eq!(code, 42),
        ev => panic!("expected exit 42, got {ev:?}"),
    }
    dbg.detach();
    cleanup(&tmp);
}
