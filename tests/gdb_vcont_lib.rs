//! Fake-stub tests for `vCont` support in
//! `decompilation_craft::debugger_gdb`:
//! `GdbStub::vcont_supported` (`qSupported:vContSupported+`
//! negotiation, with the `vCont?` action probe),
//! `GdbStub::cont_tid` / `GdbStub::step_tid` (`vCont;c:<tid>` /
//! `vCont;s:<tid>`, falling back to `Hg<tid>` + `c`/`s`), and
//! the `thread:<id>;` field of `T` stop replies parsed into
//! `StopReply::thread_id`.
//!
//! The stub is a minimal in-process RSP server on a loopback
//! `TcpListener` (the pattern from `gdb_threads_lib.rs`): it
//! acks packets, captures every payload it receives (a bad
//! checksum is NAKed, so a captured payload was on the wire
//! exactly as asserted), and answers from a fixed config.

use decompilation_craft::debugger_gdb::{GdbStub, WatchKind};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
struct FakeConfig {
    /// Reply to `qSupported:vContSupported+`.
    supported_reply: &'static str,
    /// Reply to `vCont?`.
    vcont_probe_reply: &'static str,
    /// Reply to `vCont;c:<tid>` / `vCont;s:<tid>` and to the
    /// fallback plain `c` / `s`.
    resume_reply: &'static str,
    /// Reply to `Hg<tid>`.
    hg_reply: &'static str,
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self {
            supported_reply: "PacketSize=1000;vContSupported+",
            vcont_probe_reply: "vCont;c;C;s;S",
            resume_reply: "T05thread:2a;",
            hg_reply: "OK",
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

/// Read one `$payload#cc` packet. A bad checksum is NAKed and
/// the next packet is read instead.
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
        let text = String::from_utf8_lossy(&payload).into_owned();
        seen.lock().expect("seen lock").push(text.clone());
        if text == "?" {
            write_packet(&mut stream, "S05");
        } else if text.starts_with("qSupported") {
            write_packet(&mut stream, config.supported_reply);
        } else if text == "vCont?" {
            write_packet(&mut stream, config.vcont_probe_reply);
        } else if text.starts_with("vCont;c:") || text.starts_with("vCont;s:") {
            write_packet(&mut stream, config.resume_reply);
        } else if text == "c" || text == "s" {
            write_packet(&mut stream, config.resume_reply);
        } else if text.starts_with('H') {
            write_packet(&mut stream, config.hg_reply);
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
fn vcontsupported_probe_negotiates_and_cont_step_tid_use_vcont() {
    let fake = spawn_fake(FakeConfig::default());
    let mut stub = fake.connect();

    // `vContSupported+` in the qSupported reply sends the
    // `vCont?` probe for the action list; the result is
    // cached, so the second call sends nothing.
    assert!(stub.vcont_supported().expect("vcont_supported"));
    assert!(stub.vcont_supported().expect("vcont_supported cached"));
    assert_eq!(
        fake.seen(),
        ["qSupported:vContSupported+", "vCont?"],
        "negotiation must happen once"
    );

    // Thread ids are hex without leading zeros on the wire;
    // the `T05thread:2a;` stop reply parses to tid 42.
    let stop = stub.cont_tid(0x2a).expect("cont_tid");
    assert_eq!(stop.signal, Some(5));
    assert_eq!(stop.thread_id, Some(0x2a));
    assert_eq!(stop.description(), "SIGTRAP tid 42");

    let stop = stub.step_tid(0x2a).expect("step_tid");
    assert_eq!(stop.thread_id, Some(0x2a));

    // tid 0 goes on the wire as `0` (any thread).
    stub.cont_tid(0).expect("cont_tid any thread");

    assert_eq!(
        fake.seen(),
        [
            "qSupported:vContSupported+",
            "vCont?",
            "vCont;c:2a",
            "vCont;s:2a",
            "vCont;c:0",
        ]
    );
}

#[test]
fn vcont_token_in_qsupported_reply_needs_no_probe() {
    let fake = spawn_fake(FakeConfig {
        supported_reply: "PacketSize=1000;vCont;c;s",
        vcont_probe_reply: "",
        resume_reply: "T05thread:1;",
        ..FakeConfig::default()
    });
    let mut stub = fake.connect();

    assert!(stub.vcont_supported().expect("vcont_supported"));
    let stop = stub.cont_tid(1).expect("cont_tid");
    assert_eq!(stop.thread_id, Some(1));
    assert_eq!(stop.description(), "SIGTRAP tid 1");
    assert_eq!(
        fake.seen(),
        ["qSupported:vContSupported+", "vCont;c:1"],
        "actions listed in the qSupported reply are used as-is"
    );
}

#[test]
fn unsupported_vcont_falls_back_to_hg_plus_plain_resume() {
    let fake = spawn_fake(FakeConfig {
        supported_reply: "PacketSize=1000;multiprocess+",
        ..FakeConfig::default()
    });
    let mut stub = fake.connect();

    assert!(!stub.vcont_supported().expect("vcont_supported"));

    let stop = stub.cont_tid(0x2a).expect("cont_tid fallback");
    assert_eq!(stop.thread_id, Some(0x2a));
    assert_eq!(stub.current_tid(), Some(0x2a), "Hg selection is tracked");

    stub.step_tid(0x2a).expect("step_tid fallback");

    let seen = fake.seen();
    assert_eq!(
        seen,
        ["qSupported:vContSupported+", "Hg2a", "c", "Hg2a", "s",]
    );
    assert!(
        !seen.iter().any(|p| p.starts_with("vCont")),
        "no vCont packet when unsupported: {seen:?}"
    );
}

#[test]
fn thread_field_combines_with_watchpoint_and_absent_field_is_none() {
    let fake = spawn_fake(FakeConfig {
        resume_reply: "T05watch:401000;thread:2a;",
        ..FakeConfig::default()
    });
    let mut stub = fake.connect();
    let stop = stub.cont_tid(0x2a).expect("cont_tid");
    assert_eq!(stop.watchpoint, Some((WatchKind::Write, 0x401000)));
    assert_eq!(stop.thread_id, Some(0x2a));
    assert_eq!(
        stop.description(),
        "SIGTRAP write watchpoint at 0x401000 tid 42"
    );

    let fake = spawn_fake(FakeConfig {
        resume_reply: "S05",
        ..FakeConfig::default()
    });
    let mut stub = fake.connect();
    let stop = stub.cont_tid(7).expect("cont_tid");
    assert_eq!(stop.thread_id, None);
    assert_eq!(stop.watchpoint, None);
    assert_eq!(stop.description(), "SIGTRAP");
}
