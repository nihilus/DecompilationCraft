//! Ignored QEMU gdbstub integration test for `--debug-gdb`.
//!
//! Spawns `qemu-x86_64 -g 12345` (user-mode gdbstub, no ptrace) on a sample
//! binary, then drives it with `decompilation-craft --debug-gdb
//! 127.0.0.1:12345 --arch x86_64 --file <sample> --breakpoint main`, and
//! kills QEMU afterwards. Skips when qemu, the decompilation-craft binary,
//! or a sample binary cannot be found/produced.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin_path() -> PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return PathBuf::from(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation_craft") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    if let Some(deps) = exe.parent() {
        if let Some(profile) = deps.parent() {
            return profile.join("decompilation-craft");
        }
    }
    exe
}

fn command_exists(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// True when TCP port 12345 (0x3039) is in LISTEN state, checked via
/// /proc/net/tcp{,6} so no probe connection consumes the gdbstub session.
fn gdbstub_listening() -> bool {
    for proc in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(proc) else {
            continue;
        };
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let _sl = fields.next();
            let Some(local) = fields.next() else { continue };
            let _rem = fields.next();
            let state = fields.next();
            if local.rsplit(':').next() == Some("3039") && state == Some("0A") {
                return true;
            }
        }
    }
    false
}

/// True for a PIE (`ET_DYN`) ELF: its symbols are load-base-relative
/// vaddrs, so a breakpoint set from the file alone never hits under QEMU.
fn is_pie(path: &Path) -> bool {
    let mut hdr = [0u8; 18];
    match std::fs::File::open(path).and_then(|mut f| {
        use std::io::Read;
        f.read_exact(&mut hdr)
    }) {
        Ok(()) => {
            hdr[..4] == [0x7F, b'E', b'L', b'F'] && u16::from_le_bytes([hdr[16], hdr[17]]) == 3
        }
        Err(_) => false,
    }
}

fn ensure_sample(tmp: &Path) -> Option<PathBuf> {
    let existing = PathBuf::from("/tmp/opencode/sample");
    if existing.is_file() && !is_pie(&existing) {
        return Some(existing);
    }
    if !command_exists("gcc") {
        return None;
    }
    let src = tmp.join("sample.c");
    let exe = tmp.join("sample");
    std::fs::write(
        &src,
        "int main(void){ volatile int x=7; x+=35; return x; }\n",
    )
    .ok()?;
    let compile = Command::new("gcc")
        .args(["-O0", "-g", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    compile.success().then_some(exe)
}

#[test]
#[ignore = "needs qemu + ptrace-free gdbstub"]
fn qemu_gdbstub_debug_gdb_session() {
    if !command_exists("qemu-x86_64") {
        return;
    }
    let bin = bin_path();
    if !bin.is_file() {
        return;
    }

    let tmp = common::unique_temp_path_named("qemu-gdb");
    if std::fs::create_dir_all(&tmp).is_err() {
        return;
    }
    let Some(sample) = ensure_sample(&tmp) else {
        let _ = std::fs::remove_dir_all(&tmp);
        return;
    };

    // Requested sysroot when present; "/" keeps host loader paths on a
    // native x86-64 host without /usr/x86_64-linux-gnu.
    let ld_prefix = if Path::new("/usr/x86_64-linux-gnu").is_dir() {
        "/usr/x86_64-linux-gnu"
    } else {
        "/"
    };

    let mut qemu = Command::new("qemu-x86_64")
        .args(["-g", "12345", "-L", ld_prefix])
        .arg(&sample)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn qemu-x86_64 -g 12345");

    // qemu -g stops and waits for the gdbstub connection; poll for the
    // listening socket (without connecting) before starting the client.
    let listen_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if gdbstub_listening() {
            break;
        }
        match qemu.try_wait() {
            Ok(Some(status)) => {
                let out = qemu.wait_with_output().expect("qemu output");
                let _ = std::fs::remove_dir_all(&tmp);
                panic!(
                    "qemu-x86_64 exited early ({status}):\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            Ok(None) => {
                if Instant::now() >= listen_deadline {
                    let _ = qemu.kill();
                    let _ = qemu.wait_with_output();
                    let _ = std::fs::remove_dir_all(&tmp);
                    panic!("timeout waiting for qemu gdbstub on port 12345");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                let _ = qemu.kill();
                let _ = qemu.wait_with_output();
                let _ = std::fs::remove_dir_all(&tmp);
                panic!("try_wait on qemu failed: {e}");
            }
        }
    }

    let mut client = Command::new(&bin)
        .arg("--debug-gdb")
        .arg("127.0.0.1:12345")
        .arg("--arch")
        .arg("x86_64")
        .arg("--file")
        .arg(&sample)
        .arg("--breakpoint")
        .arg("main")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn decompilation-craft --debug-gdb");

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match client.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = client.kill();
                    let _ = client.wait_with_output();
                    let _ = qemu.kill();
                    let _ = qemu.wait_with_output();
                    let _ = std::fs::remove_dir_all(&tmp);
                    panic!("timeout waiting for --debug-gdb client");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => {
                let _ = client.kill();
                let _ = client.wait_with_output();
                let _ = qemu.kill();
                let _ = qemu.wait_with_output();
                let _ = std::fs::remove_dir_all(&tmp);
                panic!("try_wait on --debug-gdb client failed: {e}");
            }
        }
    }

    let output = client.wait_with_output().expect("client output");
    let _ = qemu.kill();
    let qemu_output = qemu.wait_with_output().expect("qemu output");
    let _ = std::fs::remove_dir_all(&tmp);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let qemu_stderr = String::from_utf8_lossy(&qemu_output.stderr);
    let diag = format!("stdout:\n{stdout}\nstderr:\n{stderr}\nqemu stderr:\n{qemu_stderr}");

    assert!(
        output.status.success(),
        "expected exit success, got {}\n{diag}",
        output.status
    );
    assert!(
        stdout.contains("[gdb] connected to 127.0.0.1:12345 (x86_64)"),
        "missing gdbstub connected line\n{diag}"
    );
    assert!(
        stdout.contains("[gdb] breakpoint at"),
        "missing breakpoint line\n{diag}"
    );
    assert!(
        stdout.contains("[gdb] step ->"),
        "missing step line\n{diag}"
    );
    assert!(
        stdout.contains("[reg] rax ="),
        "missing register line\n{diag}"
    );
    assert!(
        stdout.contains("[gdb] continue"),
        "missing continue line\n{diag}"
    );
}
