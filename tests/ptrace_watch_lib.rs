//! Ignored ptrace hardware-watchpoint integration tests (Linux
//! x86_64): compile a small C counter program with gcc, launch it
//! under `NativeDebugger`, set a hardware watchpoint and assert the
//! stop reason names the firing slot.
//!
//! `WatchKind`/`WatchLen`/`Watchpoint` are defined in the private
//! per-OS backend module (`src/debugger_linux.rs`, included as
//! `imp` by `src/debugger.rs`, which does not re-export them), so
//! the values are taken from the `NativeDebugger::WATCH_*`
//! associated constants and struct fields are read through type
//! inference, without naming the types.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use decompilation_craft::debugger::{DebugEvent, NativeDebugger};
use std::process::{Command, Stdio};

const C_SOURCE: &str = "\
#include <stdio.h>\n\
volatile int counter;\n\
__attribute__((noinline)) void bump(void) { counter++; }\n\
int main(void) {\n\
    counter = 0;\n\
    for (int i = 0; i < 100000; i++) bump();\n\
    printf(\"counter=%d\\n\", (int)counter);\n\
    return 0;\n\
}\n";

fn gcc_ok() -> bool {
    Command::new("gcc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Compile the counter program into a fresh temp dir. Returns
/// `(dir, exe)`, or `None` when gcc is unavailable.
fn compile_counter(label: &str) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    if !gcc_ok() {
        return None;
    }
    let tmp =
        std::env::temp_dir().join(format!("decompcraft-watch-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create temp dir");
    let src = tmp.join("counter.c");
    let exe = tmp.join("counter");
    std::fs::write(&src, C_SOURCE).expect("write C source");
    let compile = Command::new("gcc")
        .args(["-O0", "-g", "-no-pie", "-fno-stack-protector", "-o"])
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

fn stopped_reason(ev: &DebugEvent) -> &str {
    match ev {
        DebugEvent::Stopped { reason } => reason,
        DebugEvent::Exited(code) => panic!("expected a stop, child exited ({code})"),
    }
}

fn read_counter(dbg: &NativeDebugger, counter: u64) -> i32 {
    let bytes = dbg
        .read_memory(counter, 4)
        .expect("read counter")
        .try_into()
        .unwrap();
    i32::from_le_bytes(bytes)
}

#[test]
#[ignore = "needs ptrace + gcc + nm"]
fn write_watchpoint_hits_counter_write() {
    let Some((tmp, exe)) = compile_counter("write") else {
        return;
    };
    let Some(counter) = symbol_addr(&exe, "counter") else {
        let _ = std::fs::remove_dir_all(&tmp);
        return;
    };
    let mut dbg = launch(&exe);
    let counter = dbg.runtime_addr(counter);

    // Invalid combinations are rejected before any slot is used.
    assert!(
        dbg.set_watchpoint(
            counter,
            NativeDebugger::WATCH_EXEC,
            NativeDebugger::WATCH_LEN_4
        )
        .is_err(),
        "exec watchpoint with len 4 must be rejected"
    );
    assert!(
        dbg.set_watchpoint(
            counter + 1,
            NativeDebugger::WATCH_WRITE,
            NativeDebugger::WATCH_LEN_4
        )
        .is_err(),
        "unaligned watchpoint address must be rejected"
    );
    assert!(dbg.watchpoints().is_empty());

    let slot = dbg
        .set_watchpoint(
            counter,
            NativeDebugger::WATCH_WRITE,
            NativeDebugger::WATCH_LEN_4,
        )
        .expect("set write watchpoint");
    assert_eq!(slot, 0);
    let listed = dbg.watchpoints();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].slot, 0);
    assert_eq!(listed[0].addr, counter);
    assert_eq!(listed[0].kind, NativeDebugger::WATCH_WRITE);
    assert_eq!(listed[0].len, NativeDebugger::WATCH_LEN_4);

    // Data watchpoint: stops after the writing instruction, so the
    // reason names the slot (rip is already past the store).
    let ev = dbg.continue_().expect("continue to watchpoint hit");
    let reason = stopped_reason(&ev);
    assert!(
        reason.contains("watchpoint hit slot 0"),
        "expected watchpoint hit, got: {reason}"
    );
    // First write is `counter = 0` in main (the first increment
    // would read 1); either way the value is still tiny.
    let value = read_counter(&dbg, counter);
    assert!((0..=1).contains(&value), "counter at first hit: {value}");

    dbg.remove_watchpoint(slot).expect("remove watchpoint");
    assert!(dbg.watchpoints().is_empty());
    assert!(
        dbg.remove_watchpoint(slot).is_err(),
        "removing a free slot must fail"
    );

    // All four slots fill in order; a fifth allocation fails.
    for (i, addr) in [counter, counter + 4, counter + 8, counter + 12]
        .into_iter()
        .enumerate()
    {
        let s = dbg
            .set_watchpoint(
                addr,
                NativeDebugger::WATCH_WRITE,
                NativeDebugger::WATCH_LEN_4,
            )
            .expect("set watchpoint");
        assert_eq!(s, i);
    }
    assert_eq!(dbg.watchpoints().len(), 4);
    assert!(
        dbg.set_watchpoint(
            counter,
            NativeDebugger::WATCH_WRITE,
            NativeDebugger::WATCH_LEN_4
        )
        .is_err(),
        "fifth watchpoint must be rejected"
    );
    for slot in 0..4 {
        dbg.remove_watchpoint(slot).expect("remove watchpoint");
    }
    assert!(dbg.watchpoints().is_empty());

    match dbg.continue_().expect("continue to exit") {
        DebugEvent::Exited(code) => assert_eq!(code, 0),
        ev => panic!("expected exit, got {ev:?}"),
    }
    dbg.detach();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
#[ignore = "needs ptrace + gcc + nm"]
fn exec_watchpoint_hits_function_entry() {
    let Some((tmp, exe)) = compile_counter("exec") else {
        return;
    };
    let (Some(bump), Some(counter)) = (symbol_addr(&exe, "bump"), symbol_addr(&exe, "counter"))
    else {
        let _ = std::fs::remove_dir_all(&tmp);
        return;
    };
    let mut dbg = launch(&exe);
    let bump = dbg.runtime_addr(bump);
    let counter = dbg.runtime_addr(counter);

    let slot = dbg
        .set_watchpoint(
            bump,
            NativeDebugger::WATCH_EXEC,
            NativeDebugger::WATCH_LEN_1,
        )
        .expect("set exec watchpoint");
    assert_eq!(slot, 0);

    // Execution watchpoint: stops before the instruction at bump
    // runs, so rip is exactly the watched address.
    let ev = dbg.continue_().expect("continue to exec hit");
    let reason = stopped_reason(&ev);
    assert!(
        reason.contains("watchpoint hit slot 0"),
        "expected watchpoint hit, got: {reason}"
    );
    assert!(
        reason.contains(&format!("rip 0x{bump:X}")),
        "exec hit must stop at the watchpoint address, got: {reason}"
    );
    let first = read_counter(&dbg, counter);

    // Resuming steps over the first instruction with the slot
    // disabled, so execution reaches the next bump() call and hits
    // again, with counter advanced.
    let ev = dbg.continue_().expect("continue to second exec hit");
    let reason = stopped_reason(&ev);
    assert!(
        reason.contains("watchpoint hit slot 0"),
        "expected second watchpoint hit, got: {reason}"
    );
    let second = read_counter(&dbg, counter);
    assert!(
        second > first,
        "counter must advance between exec hits: {first} -> {second}"
    );

    dbg.remove_watchpoint(slot).expect("remove watchpoint");
    match dbg.continue_().expect("continue to exit") {
        DebugEvent::Exited(code) => assert_eq!(code, 0),
        ev => panic!("expected exit, got {ev:?}"),
    }
    dbg.detach();
    let _ = std::fs::remove_dir_all(&tmp);
}
