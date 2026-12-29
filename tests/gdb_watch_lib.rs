//! Fake-stub tests for hardware watchpoints in
//! `decompilation_craft::debugger_gdb`: `GdbStub::set_watchpoint`
//! (`Z2`/`Z3`/`Z4`), `GdbStub::remove_watchpoint` (`z2`/`z3`/`z4`)
//! and the `watch:`/`rwatch:`/`awatch:` fields of `T` stop
//! replies parsed into `StopReply::watchpoint`.
//!
//! The stub is a minimal in-process RSP server on a loopback
//! `TcpListener`: it acks packets, answers `?` with `S05`,
//! captures `Z`/`z` watchpoint payloads and replies `OK`, and
//! answers `c` with a configured `T` stop reply. A bad packet
//! checksum is NAKed, so a captured payload was on the wire
//! exactly as asserted.

use decompilation_craft::debugger_gdb::{GdbStub, WatchKind};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct FakeStub {
    addr: String,
    packets: Arc<Mutex<Vec<String>>>,
}

impl FakeStub {
    fn packets(&self) -> Vec<String> {
        self.packets.lock().expect("packets lock").clone()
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

/// The exact wire form of a payload: `$payload#cc`.
fn wire(payload: &str) -> String {
    format!("${payload}#{:02x}", checksum(payload.as_bytes()))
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
    let _ = write!(stream, "{}", wire(payload));
}

fn run_fake(mut stream: TcpStream, cont_reply: String, packets: Arc<Mutex<Vec<String>>>) {
    while let Some(payload) = read_packet(&mut stream) {
        let text = String::from_utf8_lossy(&payload).into_owned();
        if text == "?" {
            write_packet(&mut stream, "S05");
        } else if text == "c" {
            write_packet(&mut stream, &cont_reply);
        } else if matches!(payload.first(), Some(b'Z' | b'z'))
            && matches!(payload.get(1), Some(b'2' | b'3' | b'4'))
        {
            packets.lock().expect("packets lock").push(text);
            write_packet(&mut stream, "OK");
        } else {
            write_packet(&mut stream, "");
        }
    }
}

fn spawn_fake(cont_reply: &str) -> FakeStub {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake stub");
    let addr = listener.local_addr().expect("fake stub addr").to_string();
    let packets = Arc::new(Mutex::new(Vec::new()));
    let server_packets = Arc::clone(&packets);
    let cont_reply = cont_reply.to_string();
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        run_fake(stream, cont_reply, server_packets);
    });
    FakeStub { addr, packets }
}

#[test]
fn set_and_remove_write_watchpoint_exact_wire() {
    let fake = spawn_fake("S05");
    let mut stub = fake.connect();
    let stop = stub.stop_reason().expect("? handshake");
    assert_eq!(stop.signal, Some(5));
    assert_eq!(stop.watchpoint, None);

    stub.set_watchpoint(0x401000, WatchKind::Write, 8)
        .expect("set write watchpoint");
    let packets = fake.packets();
    assert_eq!(packets, ["Z2,401000,8"]);
    assert_eq!(wire(&packets[0]), "$Z2,401000,8#41");
    assert_eq!(
        stub.watchpoints(),
        [(0x401000, WatchKind::Write, 8)],
        "set watchpoint must be tracked"
    );

    stub.remove_watchpoint(0x401000, WatchKind::Write)
        .expect("remove write watchpoint");
    let packets = fake.packets();
    assert_eq!(packets, ["Z2,401000,8", "z2,401000,8"]);
    assert_eq!(wire(&packets[1]), "$z2,401000,8#61");
    assert!(stub.watchpoints().is_empty());

    // Removing an untracked watchpoint fails without a packet:
    // the tracked length is what removal sends, never a guess.
    let err = stub
        .remove_watchpoint(0x401000, WatchKind::Write)
        .expect_err("untracked watchpoint must not be removed");
    assert!(err.contains("no write watchpoint"), "got: {err}");
    assert_eq!(fake.packets().len(), 2, "no packet for untracked removal");
}

#[test]
fn read_and_access_watchpoints_use_z3_and_z4() {
    let fake = spawn_fake("S05");
    let mut stub = fake.connect();
    stub.stop_reason().expect("? handshake");

    stub.set_watchpoint(0x2000, WatchKind::Read, 4)
        .expect("set read watchpoint");
    // Length is a hex field: 16 bytes goes on the wire as `10`.
    stub.set_watchpoint(0x3000, WatchKind::Access, 16)
        .expect("set access watchpoint");
    stub.remove_watchpoint(0x3000, WatchKind::Access)
        .expect("remove access watchpoint");

    assert_eq!(fake.packets(), ["Z3,2000,4", "Z4,3000,10", "z4,3000,10"]);
    assert_eq!(stub.watchpoints(), [(0x2000, WatchKind::Read, 4)]);

    // A zero length is rejected before anything is sent.
    assert!(
        stub.set_watchpoint(0x2000, WatchKind::Read, 0).is_err(),
        "zero-length watchpoint must be rejected"
    );
    assert_eq!(fake.packets().len(), 3);
}

#[test]
fn cont_watchpoint_stop_fields_are_parsed() {
    let cases: [(&str, WatchKind, u64); 3] = [
        ("T05watch:401000;", WatchKind::Write, 0x401000),
        ("T05rwatch:402000;thread:1;", WatchKind::Read, 0x402000),
        ("T05thread:1;awatch:403000;", WatchKind::Access, 0x403000),
    ];
    for (reply, kind, addr) in cases {
        let fake = spawn_fake(reply);
        let mut stub = fake.connect();
        let stop = stub.cont().expect("continue to watchpoint stop");
        assert_eq!(stop.signal, Some(5), "reply: {reply}");
        assert_eq!(stop.watchpoint, Some((kind, addr)), "reply: {}", stop.raw);
        assert!(
            stop.description().contains("watchpoint"),
            "description must surface the watchpoint: {}",
            stop.description()
        );
    }
}
