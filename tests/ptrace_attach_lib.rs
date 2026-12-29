//! Ignored Linux ptrace attach-by-pid integration test.
//!
//! Spawns `/bin/sleep 30`, attaches to it by pid through the dispatch
//! `Debugger::attach` (Linux native backend `PTRACE_ATTACH`), checks
//! the thread map and register access at the attach stop, then
//! detaches and verifies the process is still alive afterwards.

#![cfg(target_os = "linux")]

use decompilation_craft::debugger::Debugger;
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
#[ignore = "needs ptrace + /bin/sleep"]
fn ptrace_attach_by_pid_sleep() {
    if !std::path::Path::new("/bin/sleep").exists() {
        return;
    }

    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sleep 30");
    let pid = child.id() as i32;

    // Wait until the child has exec'd sleep (until then /proc/<pid>/exe
    // still points at this test binary).
    for _ in 0..200 {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        if exe.ends_with("/sleep") {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut dbg = Debugger::attach(pid, 0).expect("attach by pid");
    assert_eq!(dbg.pid(), pid);
    assert!(
        dbg.threads().contains(&pid),
        "threads() = {:?} must contain pid {pid}",
        dbg.threads()
    );
    assert!(
        dbg.exe_path.ends_with("/sleep"),
        "exe_path = {:?}",
        dbg.exe_path
    );
    let regs = dbg.registers().expect("registers readable at attach stop");
    assert_ne!(regs.rip, 0, "rip must be readable at the attach stop");

    dbg.detach();
    assert!(
        child.try_wait().expect("try_wait after detach").is_none(),
        "sleep child must still be alive after detach"
    );

    child.kill().expect("kill sleep child");
    let _ = child.wait();
}
