//! Ignored Linux ptrace thread integration test.
//!
//! Compiles a small pthread/fork debuggee with gcc and drives it
//! through `NativeDebugger` (the Linux ptrace backend): in `long`
//! mode a worker thread is created while the main thread is being
//! single-stepped, and the test polls `threads()` at each step stop
//! until the clone is discovered; in `short` mode the process runs
//! to a main-thread exit and the non-main exits in between must not
//! be reported as the terminal event.

#![cfg(target_os = "linux")]

use decompilation_craft::debugger::{DebugEvent, NativeDebugger};
use std::process::{Command, Stdio};

const C_SOURCE: &str = r#"
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

static void *worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 300; i++)
        usleep(10000);
    return 0;
}

static void *worker_short(void *arg) {
    (void)arg;
    for (int i = 0; i < 5; i++)
        usleep(10000);
    return 0;
}

int main(int argc, char **argv) {
    int long_mode = argc > 1 && argv[1][0] == 'l';
    pthread_t t;
    if (pthread_create(&t, 0, long_mode ? worker : worker_short, 0) != 0)
        return 3;
    pid_t f = fork();
    if (f == 0)
        _exit(7);
    if (long_mode) {
        for (int i = 0; i < 300; i++)
            usleep(10000);
    } else {
        for (int i = 0; i < 10; i++)
            usleep(10000);
    }
    pthread_join(t, 0);
    return 42;
}
"#;

#[test]
#[ignore = "needs ptrace + gcc"]
fn ptrace_clone_discovers_pthread_and_main_exit_is_terminal() {
    let gcc_ok = Command::new("gcc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !gcc_ok {
        return;
    }

    let tmp = std::env::temp_dir().join(format!("decompcraft-threads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create temp dir");

    let src = tmp.join("threads.c");
    let exe = tmp.join("threads");
    std::fs::write(&src, C_SOURCE).expect("write C source");

    let compile = Command::new("gcc")
        .args([
            "-O0",
            "-g",
            "-no-pie",
            "-fno-stack-protector",
            "-pthread",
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

    // Long mode: single-step the main thread until the clone event
    // for the worker tid has been consumed (threads() grows to >= 2).
    let mut dbg =
        NativeDebugger::launch(&exe, &["long".to_string()], 0).expect("launch long-mode debuggee");
    let main_tid = dbg.pid();
    assert_eq!(dbg.threads(), vec![main_tid]);
    assert_eq!(dbg.current_tid(), main_tid);

    let mut saw_clone = false;
    for _ in 0..500_000 {
        match dbg.step_into().expect("step_into") {
            DebugEvent::Stopped { .. } => {}
            DebugEvent::Exited(code) => {
                dbg.detach();
                let _ = std::fs::remove_dir_all(&tmp);
                panic!("debuggee exited ({code}) before clone was observed");
            }
        }
        assert!(dbg.threads().contains(&main_tid));
        assert!(dbg.threads().contains(&dbg.current_tid()));
        if dbg.threads().len() >= 2 {
            saw_clone = true;
            break;
        }
    }
    assert!(
        saw_clone,
        "clone never observed; threads() = {:?}",
        dbg.threads()
    );
    // Registers come from the currently selected (stopped) tid.
    let regs = dbg.registers().expect("registers at clone stop");
    assert_ne!(regs.rip, 0);
    dbg.detach();
    assert!(dbg.threads().is_empty(), "detach must drop every tid");

    // Short mode: worker and fork-child exits are consumed silently;
    // the run reports only the main tid's exit.
    let mut dbg = NativeDebugger::launch(&exe, &["short".to_string()], 0)
        .expect("launch short-mode debuggee");
    match dbg.continue_().expect("continue to exit") {
        DebugEvent::Exited(code) => assert_eq!(code, 42),
        DebugEvent::Stopped { reason } => {
            dbg.detach();
            let _ = std::fs::remove_dir_all(&tmp);
            panic!("expected Exited(42), got stop: {reason}");
        }
    }
    assert!(dbg.is_exited());
    dbg.detach();

    let _ = std::fs::remove_dir_all(&tmp);
}
