//! Fake-stub tests for `GdbStub::write_mem` (binary `X` packets) and
//! `GdbStub::enable_no_ack` (`QStartNoAckMode`) in
//! `decompilation_craft::debugger_gdb`.
//!
//! The stub is a minimal in-process RSP server on a loopback
//! `TcpListener`: it acks packets, answers `?` and
//! `QStartNoAckMode`, captures `X` payloads (unescaping the binary
//! part) and replies `OK`. Packet checksums are computed over the
//! escaped wire bytes, matching QEMU's gdbstub (verified against
//! qemu-x86_64 8.2.2: the wire checksum is acked, the
//! logical/unescaped checksum is NAKed).

use decompilation_craft::debugger_gdb::GdbStub;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
struct CapturedWrite {
    addr: u64,
    data: Vec<u8>,
}

#[derive(Clone)]
struct FakeConfig {
    reject_no_ack: bool,
    /// Delay before a stray `+` ack is sent after the reply to an
    /// `X` packet in no-ack mode. A client still waiting for acks
    /// would block on it; a no-ack client returns on the reply.
    delayed_ack: Option<Duration>,
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self {
            reject_no_ack: false,
            delayed_ack: None,
        }
    }
}

struct FakeStub {
    addr: String,
    writes: Arc<Mutex<Vec<CapturedWrite>>>,
}

impl FakeStub {
    fn writes(&self) -> Vec<CapturedWrite> {
        self.writes.lock().expect("writes lock").clone()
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

/// Read one `$payload#cc` packet, returning the payload exactly as
/// it appeared on the wire (escape sequences preserved). A bad
/// checksum is NAKed and the next packet is read instead.
fn read_packet(stream: &mut TcpStream) -> Option<Vec<u8>> {
    loop {
        // Skip anything that is not a packet start (acks from the
        // client, stray bytes).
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

fn write_packet(stream: &mut TcpStream, payload: &str, ack: bool) {
    if ack {
        let _ = stream.write_all(b"+");
    }
    let csum = checksum(payload.as_bytes());
    let _ = write!(stream, "${payload}#{csum:02x}");
}

fn unescape(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'}' && i + 1 < data.len() {
            out.push(data[i + 1] ^ 0x20);
            i += 2;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

fn run_fake(mut stream: TcpStream, config: FakeConfig, writes: Arc<Mutex<Vec<CapturedWrite>>>) {
    let mut no_ack = false;
    while let Some(payload) = read_packet(&mut stream) {
        if payload == b"?" {
            write_packet(&mut stream, "S05", !no_ack);
        } else if payload == b"QStartNoAckMode" {
            if config.reject_no_ack {
                write_packet(&mut stream, "", !no_ack);
            } else {
                write_packet(&mut stream, "OK", !no_ack);
                no_ack = true;
            }
        } else if payload.first() == Some(&b'X') {
            if let Some(colon) = payload.iter().position(|&b| b == b':') {
                let header = String::from_utf8_lossy(&payload[1..colon]).into_owned();
                let mut parts = header.split(',');
                let addr = parts
                    .next()
                    .and_then(|s| u64::from_str_radix(s, 16).ok())
                    .unwrap_or(0);
                let data = unescape(&payload[colon + 1..]);
                writes
                    .lock()
                    .expect("writes lock")
                    .push(CapturedWrite { addr, data });
            }
            if no_ack {
                write_packet(&mut stream, "OK", false);
                if let Some(delay) = config.delayed_ack {
                    if let Ok(mut delayed) = stream.try_clone() {
                        std::thread::spawn(move || {
                            std::thread::sleep(delay);
                            let _ = delayed.write_all(b"+");
                        });
                    }
                }
            } else {
                write_packet(&mut stream, "OK", true);
            }
        } else {
            write_packet(&mut stream, "", !no_ack);
        }
    }
}

fn spawn_fake(config: FakeConfig) -> FakeStub {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake stub");
    let addr = listener.local_addr().expect("fake stub addr").to_string();
    let writes = Arc::new(Mutex::new(Vec::new()));
    let server_writes = Arc::clone(&writes);
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        run_fake(stream, config, server_writes);
    });
    FakeStub { addr, writes }
}

fn special_data() -> Vec<u8> {
    let mut data = vec![b'$', b'#', b'*', b'}', 0x00, 0xff, 0x0a, 0x03];
    data.extend((0u16..600).map(|i| (i % 251) as u8));
    data
}

#[test]
fn write_mem_escapes_specials_and_chunks() {
    let fake = spawn_fake(FakeConfig::default());
    let mut stub = fake.connect();
    let stop = stub.stop_reason().expect("? handshake");
    assert_eq!(stop.signal, Some(5));

    let data = special_data(); // 608 bytes: 512 + 96 chunks
    stub.write_mem(0x1000, &data).expect("write_mem");
    stub.write_mem(0x1000, &[]).expect("empty write_mem");

    let writes = fake.writes();
    assert_eq!(writes.len(), 2, "empty write must not send a packet");
    assert_eq!(writes[0].addr, 0x1000);
    assert_eq!(writes[0].data, data[..512]);
    assert_eq!(writes[1].addr, 0x1000 + 512);
    assert_eq!(writes[1].data, data[512..]);
}

#[test]
fn enable_no_ack_write_does_not_wait_for_ack() {
    let fake = spawn_fake(FakeConfig {
        reject_no_ack: false,
        delayed_ack: Some(Duration::from_millis(300)),
    });
    let mut stub = fake.connect();
    stub.stop_reason().expect("? handshake");
    assert!(stub.enable_no_ack().expect("enable_no_ack"));

    let data = special_data();
    let start = Instant::now();
    stub.write_mem(0x2000, &data)
        .expect("write_mem in no-ack mode");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(150),
        "write_mem waited for the delayed ack: {elapsed:?}"
    );

    let writes = fake.writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].addr, 0x2000);
    assert_eq!(writes[0].data, data[..512]);
    assert_eq!(writes[1].addr, 0x2000 + 512);
    assert_eq!(writes[1].data, data[512..]);
}

#[test]
fn enable_no_ack_rejected_returns_false_and_write_still_works() {
    let fake = spawn_fake(FakeConfig {
        reject_no_ack: true,
        delayed_ack: None,
    });
    let mut stub = fake.connect();
    stub.stop_reason().expect("? handshake");
    assert_eq!(stub.enable_no_ack().expect("enable_no_ack rejected"), false);

    let data = special_data();
    stub.write_mem(0x3000, &data)
        .expect("write_mem in ack mode");
    let writes = fake.writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].addr, 0x3000);
    assert_eq!(writes[0].data, data[..512]);
    assert_eq!(writes[1].addr, 0x3000 + 512);
    assert_eq!(writes[1].data, data[512..]);
}
