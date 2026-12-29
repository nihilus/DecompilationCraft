//! Ignored ptrace integration test for the `--debug-run` headless mode.

fn bin_path() -> std::path::PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return std::path::PathBuf::from(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation_craft") {
        return std::path::PathBuf::from(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    if let Some(deps) = exe.parent() {
        if let Some(profile) = deps.parent() {
            return profile.join("decompilation-craft");
        }
    }
    exe
}

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
#[ignore = "needs ptrace + gcc"]
fn debug_run_breakpoint_and_exit() {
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

    let tmp = std::env::temp_dir().join(format!("decompcraft-dbg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create temp dir");

    let src = tmp.join("main.c");
    let exe = tmp.join("main");
    std::fs::write(
        &src,
        "int main(void){ volatile int x=7; x+=35; return x; }\n",
    )
    .expect("write C source");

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

    let mut child = Command::new(bin_path())
        .arg("--debug-run")
        .arg(&exe)
        .arg("--breakpoint")
        .arg("main")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn decompilation-craft --debug-run");

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_dir_all(&tmp);
                    panic!("timeout");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_dir_all(&tmp);
                panic!("try_wait failed: {e}");
            }
        }
    }

    let output = child.wait_with_output().expect("wait_with_output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        output.status.success(),
        "expected exit success, got {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("[debug] breakpoint at") || stdout.contains("breakpoint"),
        "missing breakpoint marker\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("[reg] rax =") || stdout.contains("[reg] rip ="),
        "missing register line\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("[stack]"),
        "missing [stack] marker\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("[frames]") && stdout.contains("[frame] #0"),
        "missing [frames]/[frame] lines\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // headless_session stops at the first stop/exit after one continue:
    // "[debug] exited {code}", or "[debug] stopped: ..." on a re-stop.
    assert!(
        stdout.contains("[debug] exited") || stdout.contains("[debug] stopped:"),
        "missing terminal exited/stopped marker\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
