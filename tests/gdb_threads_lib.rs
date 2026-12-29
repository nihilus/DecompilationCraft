//! Fake-stub tests for `GdbStub::list_threads` (`qfThreadInfo` /
//! `qsThreadInfo`), `GdbStub::set_thread` (`Hg<tid>`) and
//! `GdbStub::set_continue_thread` (`Hc<tid>`) in
//! `decompilation_craft::debugger_gdb`.
//!
//! The stub is a minimal in-process RSP server on a loopback
//! `TcpListener` (the pattern from `gdb_xpacket_lib.rs`): it acks
//! packets, captures every payload it receives, and answers the
//! thread packets from a fixed config.

use decompilation_craft::debugger_gdb::GdbStub;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
struct FakeConfig {
    /// Reply to the first `qfThreadInfo`.
    qf_reply: &'static str,
    /// Reply to every following `qsThreadInfo`.
    qs_reply: &'static str,
    /// Reply to `Hg<tid>` (`""` = unsupported, RSP empty reply).
    hg_reply: &'static str,
    /// Reply to `Hc<tid>`.
    hc_reply: &'static str,
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self {
            qf_reply: "m1,2a,10",
            qs_reply: "l",
            hg_reply: "OK",
            hc_reply: "OK",
        }
    }
}

struct FakeStub {
    addr: String,
    seen: Arc<Mutex<Vec<String>>>,
}

impl FakeStub {
    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("seen lock").clone()
    }

    fn connect(&self) -> GdbStub {
        GdbStub::connect_arch(&self.addr, "x86_64").expect("connect to fake stub")
    }
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, b| acc.wrapping_add(*b))
}

fn read_byte(stream: &mut TcpStream) -> Option<u8> {
    let mut b = [0u8; 1];
    stream.read_exact(&mut b).ok()?;
    Some(b[0])
}

/// Read one `$payload#cc` packet. A bad checksum is NAKed and the
/// next packet is read instead.
fn read_packet(stream: &mut TcpStream) -> Option<Vec<u8>> {
    loop {
        loop {
            if read_byte(stream)? == b'$' {
                break;
            }
        }
        let mut payload = Vec::new();
        loop {
            match read_byte(stream)? {
                b'#' => break,
                b'}' => {
                    payload.push(b'}');
                    payload.push(read_byte(stream)?);
                }
                b => payload.push(b),
            }
        }
        let hi = read_byte(stream)?;
        let lo = read_byte(stream)?;
        let recv = Some((hex_value(hi)? << 4) | hex_value(lo)?);
        if recv == Some(checksum(&payload)) {
            return Some(payload);
        }
        let _ = stream.write_all(b"-");
    }
}

fn write_packet(stream: &mut TcpStream, payload: &str) {
    let _ = stream.write_all(b"+");
    let csum = checksum(payload.as_bytes());
    let _ = write!(stream, "${payload}#{csum:02x}");
}

fn run_fake(mut stream: TcpStream, config: FakeConfig, seen: Arc<Mutex<Vec<String>>>) {
    while let Some(payload) = read_packet(&mut stream) {
        seen.lock()
            .expect("seen lock")
            .push(String::from_utf8_lossy(&payload).into_owned());
        if payload == b"qfThreadInfo" {
            write_packet(&mut stream, config.qf_reply);
        } else if payload == b"qsThreadInfo" {
            write_packet(&mut stream, config.qs_reply);
        } else if payload.len() >= 2 && payload[0] == b'H' {
            let reply = match payload[1] {
                b'g' => config.hg_reply,
                b'c' => config.hc_reply,
                _ => "",
            };
            write_packet(&mut stream, reply);
        } else {
            write_packet(&mut stream, "");
        }
    }
}

fn spawn_fake(config: FakeConfig) -> FakeStub {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake stub");
    let addr = listener.local_addr().expect("fake stub addr").to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let server_seen = Arc::clone(&seen);
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        run_fake(stream, config, server_seen);
    });
    FakeStub { addr, seen }
}

#[test]
fn list_threads_parses_m_page_then_l_terminator() {
    let fake = spawn_fake(FakeConfig::default());
    let mut stub = fake.connect();

    let tids = stub.list_threads().expect("list_threads");
    assert_eq!(tids, vec![1, 42, 16]);
    assert_eq!(fake.seen(), vec!["qfThreadInfo", "qsThreadInfo"]);
}

#[test]
fn list_threads_empty_first_reply_means_no_threads() {
    let fake = spawn_fake(FakeConfig {
        qf_reply: "",
        ..FakeConfig::default()
    });
    let mut stub = fake.connect();

    let tids = stub.list_threads().expect("list_threads");
    assert_eq!(tids, Vec::<u64>::new());
    assert_eq!(fake.seen(), vec!["qfThreadInfo"]);
}

#[test]
fn set_thread_sends_hg_and_tracks_current() {
    let fake = spawn_fake(FakeConfig::default());
    let mut stub = fake.connect();

    stub.set_thread(42).expect("set_thread");
    assert_eq!(stub.current_tid(), Some(42));
    assert_eq!(fake.seen(), vec!["Hg2a"]);
}

#[test]
fn set_continue_thread_sends_hc_without_changing_current() {
    let fake = spawn_fake(FakeConfig::default());
    let mut stub = fake.connect();

    stub.set_thread(42).expect("set_thread");
    stub.set_continue_thread(16).expect("set_continue_thread");
    assert_eq!(fake.seen(), vec!["Hg2a", "Hc10"]);
    assert_eq!(stub.current_tid(), Some(42));
}

#[test]
fn set_thread_empty_reply_is_unsupported_err() {
    let fake = spawn_fake(FakeConfig {
        hg_reply: "",
        ..FakeConfig::default()
    });
    let mut stub = fake.connect();

    let err = stub.set_thread(1).expect_err("empty Hg reply must be Err");
    assert!(
        err.contains("Hg1") && err.contains("empty"),
        "error should name the packet and empty reply: {err}"
    );
    assert_eq!(stub.current_tid(), None);
    assert_eq!(fake.seen(), vec!["Hg1"]);
}
