//! Tests for SigClient in `src/signatures/sigclient.rs`:
//! pure frame/hash helpers plus a fake TCP server (std listener on
//! 127.0.0.1:0) speaking the documented LUM1/LUMR framing.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use decompilation_craft::signatures::sigclient::{
    self, ENV_SIGCLIENT_TIMEOUT_VAR, ENV_SIGCLIENT_VAR, MAX_FRAME_BYTES, MAX_HASH_INPUT_BYTES,
    REQUEST_MAGIC, RESPONSE_MAGIC, SigClientConfig, SigMatch,
};

const KEY: &[u8] = b"\x55\x48\x89\xe5\x53\xc3";

fn config(port: u16) -> SigClientConfig {
    SigClientConfig {
        host: "127.0.0.1".to_string(),
        port,
        timeout_ms: 2000,
        ..SigClientConfig::default()
    }
}

/// Expected request frame for `key`, built by hand (not via the
/// client's encoder) from the documented framing and digest.
fn expected_request_frame(key: &[u8]) -> Vec<u8> {
    let digest = sigclient::function_hash(key);
    let mut frame = Vec::new();
    frame.extend_from_slice(&REQUEST_MAGIC);
    frame.extend_from_slice(&(digest.len() as u32).to_le_bytes());
    frame.extend_from_slice(&digest);
    frame
}

/// Canned response frame built by hand from the documented layout:
/// magic, payload length, status, count, name/proto records.
fn canned_frame(status: u8, records: &[(&str, &str)]) -> Vec<u8> {
    let mut payload = vec![status];
    payload.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for (name, proto) in records {
        payload.extend_from_slice(&(name.len() as u32).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(&(proto.len() as u32).to_le_bytes());
        payload.extend_from_slice(proto.as_bytes());
    }
    let mut frame = Vec::new();
    frame.extend_from_slice(&RESPONSE_MAGIC);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn canned_match_frame() -> Vec<u8> {
    canned_frame(1, &[("malloc", "void *malloc(size_t)")])
}

/// Fake server: accepts `expected` connections on an ephemeral
/// localhost port, records each raw request frame, and answers via
/// `handler(connection_index, request_frame) -> response bytes`.
struct FakeServer {
    port: u16,
    join: Option<std::thread::JoinHandle<Vec<Vec<u8>>>>,
}

fn spawn_fake(
    expected: usize,
    handler: impl FnMut(usize, &[u8]) -> Vec<u8> + Send + 'static,
) -> FakeServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake server");
    let port = listener.local_addr().expect("local addr").port();
    let join = std::thread::spawn(move || {
        let mut handler = handler;
        let mut requests = Vec::new();
        for index in 0..expected {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut frame = Vec::new();
            let mut header = [0u8; 8];
            if stream.read_exact(&mut header).is_ok() {
                frame.extend_from_slice(&header);
                let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
                let mut payload = vec![0u8; len.min(1024 * 1024)];
                if stream.read_exact(&mut payload).is_ok() {
                    frame.extend_from_slice(&payload);
                }
            }
            let response = handler(index, &frame);
            requests.push(frame);
            if !response.is_empty() {
                stream.write_all(&response).ok();
            }
            stream.shutdown(std::net::Shutdown::Both).ok();
        }
        requests
    });
    FakeServer {
        port,
        join: Some(join),
    }
}

impl FakeServer {
    fn finish(mut self) -> Vec<Vec<u8>> {
        let join = self.join.take().expect("finish called once");
        join.join().expect("fake server thread")
    }
}

#[test]
fn sha256_known_vectors_and_normalization() {
    let hex = |bytes: &[u8]| {
        sigclient::sha256(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Zeroed relocatable ranges change the hash; out-of-range and
    // reversed ranges are clamped away.
    let bytes = [0x55, 0x48, 0x48, 0x8b, 0x05];
    let normalized = sigclient::normalize_function_bytes(&bytes, &[(2, 99), (4, 2), (99, 100)]);
    assert_eq!(normalized, vec![0x55, 0x48, 0, 0, 0]);
    assert_eq!(
        sigclient::normalized_function_hash(&bytes, &[(2, 5)]),
        sigclient::function_hash(&[0x55, 0x48, 0, 0, 0])
    );
    assert_ne!(
        sigclient::normalized_function_hash(&bytes, &[(2, 5)]),
        sigclient::function_hash(&bytes)
    );

    // Timeout normalisation: 0 -> default, oversize -> cap.
    let mut cfg = SigClientConfig::default();
    assert_eq!(sigclient::effective_timeout_ms(&cfg), 1500);
    cfg.timeout_ms = 0;
    assert_eq!(
        sigclient::effective_timeout_ms(&cfg),
        sigclient::DEFAULT_TIMEOUT_MS
    );
    cfg.timeout_ms = u64::MAX;
    assert_eq!(
        sigclient::effective_timeout_ms(&cfg),
        sigclient::MAX_TIMEOUT_MS
    );
}

#[test]
fn frame_encode_decode_roundtrip_and_caps() {
    let digest = sigclient::function_hash(b"abc");
    assert_eq!(
        sigclient::encode_request_frame(&digest).expect("encode request"),
        expected_request_frame(b"abc")
    );

    let matches = vec![
        SigMatch {
            name: "malloc".to_string(),
            signature: "void *malloc(size_t)".to_string(),
        },
        SigMatch {
            name: "free".to_string(),
            signature: String::new(),
        },
    ];
    let frame = sigclient::encode_response_frame(&matches).expect("encode response");
    let (decoded, consumed) = sigclient::decode_response_frame(&frame).expect("decode response");
    assert_eq!(decoded, matches);
    assert_eq!(consumed, frame.len());

    // Pure decoder rejects bad magic, truncation and oversize
    // lengths before trusting them.
    let mut bad_magic = frame.clone();
    bad_magic[0] = b'X';
    assert!(
        sigclient::decode_response_frame(&bad_magic)
            .unwrap_err()
            .contains("magic")
    );
    assert!(
        sigclient::decode_response_frame(&frame[..5])
            .unwrap_err()
            .contains("truncated")
    );
    assert!(
        sigclient::decode_response_frame(&frame[..frame.len() - 1])
            .unwrap_err()
            .contains("truncated")
    );
    let mut oversize = Vec::new();
    oversize.extend_from_slice(&RESPONSE_MAGIC);
    oversize.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
    assert!(
        sigclient::decode_response_frame(&oversize)
            .unwrap_err()
            .contains("exceeds cap")
    );

    // Payload parser is strict about trailing bytes and status.
    let mut payload = sigclient::encode_response_payload(&matches).expect("payload");
    payload.push(0);
    assert!(
        sigclient::parse_response_payload(&payload)
            .unwrap_err()
            .contains("trailing")
    );
    assert!(
        sigclient::parse_response_payload(&[9, 0, 0, 0, 0])
            .unwrap_err()
            .contains("status")
    );

    // Encoder refuses payloads over the cap.
    let huge = vec![0u8; MAX_FRAME_BYTES + 1];
    assert!(sigclient::encode_frame(&REQUEST_MAGIC, &huge).is_err());
}

#[test]
fn lookup_sends_framing_and_parses_canned_response() {
    let server = spawn_fake(1, |_, _| canned_match_frame());
    let matches = sigclient::lookup(&config(server.port), KEY).expect("lookup");
    assert_eq!(
        matches,
        vec![SigMatch {
            name: "malloc".to_string(),
            signature: "void *malloc(size_t)".to_string(),
        }]
    );
    let requests = server.finish();
    assert_eq!(requests, vec![expected_request_frame(KEY)]);
}

#[test]
fn lookup_no_match_status_returns_empty() {
    let server = spawn_fake(1, |_, _| canned_frame(0, &[]));
    let matches = sigclient::lookup(&config(server.port), KEY).expect("lookup");
    assert!(matches.is_empty());
    assert_eq!(server.finish(), vec![expected_request_frame(KEY)]);
}

#[test]
fn truncated_response_is_retried_once_and_succeeds() {
    let full = canned_match_frame();
    let partial = full[..5].to_vec();
    let server = spawn_fake(2, move |index, _| {
        if index == 0 {
            partial.clone()
        } else {
            full.clone()
        }
    });
    let matches = sigclient::lookup(&config(server.port), KEY).expect("lookup after retry");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].name, "malloc");
    let requests = server.finish();
    assert_eq!(
        requests,
        vec![expected_request_frame(KEY), expected_request_frame(KEY)],
        "client must resend the identical frame exactly once"
    );
}

#[test]
fn truncated_response_twice_errors_gracefully() {
    let full = canned_match_frame();
    let partial = full[..full.len() - 3].to_vec();
    let server = spawn_fake(2, move |_, _| partial.clone());
    let err = sigclient::lookup(&config(server.port), KEY).unwrap_err();
    assert!(err.contains("truncated"), "error: {err}");
    assert_eq!(server.finish().len(), 2);
}

#[test]
fn clean_eof_without_response_returns_empty_without_retry() {
    let server = spawn_fake(1, |_, _| Vec::new());
    let started = Instant::now();
    let matches = sigclient::lookup(&config(server.port), KEY).expect("clean EOF is empty");
    assert!(matches.is_empty());
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(server.finish(), vec![expected_request_frame(KEY)]);
}

#[test]
fn bad_magic_response_errors_without_retry() {
    let mut frame = canned_match_frame();
    frame[0] = b'X';
    let server = spawn_fake(1, move |_, _| frame.clone());
    let err = sigclient::lookup(&config(server.port), KEY).unwrap_err();
    assert!(err.contains("magic"), "error: {err}");
    assert_eq!(server.finish().len(), 1);
}

#[test]
fn oversize_response_frame_errors_without_retry() {
    let mut frame = Vec::new();
    frame.extend_from_slice(&RESPONSE_MAGIC);
    frame.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
    let server = spawn_fake(1, move |_, _| frame.clone());
    let err = sigclient::lookup(&config(server.port), KEY).unwrap_err();
    assert!(err.contains("exceeds cap"), "error: {err}");
    assert_eq!(server.finish().len(), 1);
}

#[test]
fn unreachable_server_errors_quickly() {
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    // Listener dropped here: the port now refuses connections.
    let started = Instant::now();
    let err = sigclient::lookup(&config(port), KEY).unwrap_err();
    assert!(err.contains("connect"), "error: {err}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn lookup_rejects_bad_inputs_without_network() {
    let cfg = config(1);
    assert!(sigclient::lookup(&cfg, b"").unwrap_err().contains("empty"));
    let huge = vec![0u8; MAX_HASH_INPUT_BYTES + 1];
    assert!(
        sigclient::lookup(&cfg, &huge)
            .unwrap_err()
            .contains("exceeds cap")
    );
    assert!(sigclient::lookup_digest(&cfg, b"short").is_err());
}

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn env_disabled_returns_none_quickly_and_env_parsing() {
    // SAFETY (edition 2024): set_var/remove_var are unsafe; this is
    // the only test in this binary that touches the env, serialised
    // by ENV_LOCK, and the saved values are restored below. Every
    // other test uses an explicit SigClientConfig (lookup ignores env).
    let _guard = ENV_LOCK.lock().expect("env lock");
    let saved_addr = std::env::var_os(ENV_SIGCLIENT_VAR);
    let saved_timeout = std::env::var_os(ENV_SIGCLIENT_TIMEOUT_VAR);

    unsafe {
        std::env::remove_var(ENV_SIGCLIENT_VAR);
        std::env::remove_var(ENV_SIGCLIENT_TIMEOUT_VAR);
    }
    let started = Instant::now();
    assert!(sigclient::config_from_env().is_none());
    assert!(sigclient::lookup_from_env(KEY).is_none());
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "disabled env lookup must not touch the network"
    );

    for off in ["", "0", "off", "OFF", "no", "none", "false"] {
        unsafe {
            std::env::set_var(ENV_SIGCLIENT_VAR, off);
        }
        assert!(
            sigclient::config_from_env().is_none(),
            "{off:?} must disable SigClient"
        );
    }

    unsafe {
        std::env::set_var(ENV_SIGCLIENT_VAR, " 127.0.0.1:9999 ");
    }
    let cfg = sigclient::config_from_env().expect("enabled config");
    assert_eq!(cfg.host, "127.0.0.1");
    assert_eq!(cfg.port, 9999);
    assert_eq!(cfg.timeout_ms, sigclient::DEFAULT_TIMEOUT_MS);

    unsafe {
        std::env::set_var(ENV_SIGCLIENT_TIMEOUT_VAR, "250");
    }
    assert_eq!(
        sigclient::config_from_env().expect("config").timeout_ms,
        250
    );

    unsafe {
        std::env::set_var(ENV_SIGCLIENT_VAR, "127.0.0.1");
    }
    let cfg = sigclient::config_from_env().expect("host-only config");
    assert_eq!(cfg.port, sigclient::DEFAULT_PORT);

    unsafe {
        match &saved_addr {
            Some(value) => std::env::set_var(ENV_SIGCLIENT_VAR, value),
            None => std::env::remove_var(ENV_SIGCLIENT_VAR),
        }
        match &saved_timeout {
            Some(value) => std::env::set_var(ENV_SIGCLIENT_TIMEOUT_VAR, value),
            None => std::env::remove_var(ENV_SIGCLIENT_TIMEOUT_VAR),
        }
    }
}

#[test]
fn lookup_normalized_zeroes_relocatable_bytes_in_request() {
    let server = spawn_fake(1, |_, _| canned_frame(0, &[]));
    let ranges = [(2usize, 5usize)];
    let matches = sigclient::lookup_normalized(&config(server.port), KEY, &ranges).expect("lookup");
    assert!(matches.is_empty());
    let digest = sigclient::normalized_function_hash(KEY, &ranges);
    let mut expected = Vec::new();
    expected.extend_from_slice(&REQUEST_MAGIC);
    expected.extend_from_slice(&(digest.len() as u32).to_le_bytes());
    expected.extend_from_slice(&digest);
    assert_eq!(server.finish(), vec![expected]);
}

#[test]
fn client_ca_pem_size_is_capped_before_full_allocation() {
    let path = std::env::temp_dir().join(format!("sigclient-ca-cap-{}.pem", std::process::id()));
    std::fs::write(&path, vec![b'A'; sigclient::MAX_PEM_BYTES + 1]).expect("write oversized CA");
    let cfg = SigClientConfig {
        tls: true,
        ca_cert: Some(path.clone()),
        ..SigClientConfig::default()
    };
    let err = sigclient::client_tls_config(&cfg).unwrap_err();
    assert!(
        err.contains("exceeds") && err.contains(&sigclient::MAX_PEM_BYTES.to_string()),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_file(&path);
}
