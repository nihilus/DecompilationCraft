//! TLS integration tests for `src/signatures/sigclient.rs` and
//! `src/signatures/sigserver.rs`: rustls certificate verification,
//! no-downgrade, IPv4/IPv6 shared team DB over TLS, and frame caps.
//!
//! Certificates are generated at test time with system `openssl` (no
//! committed test trust anchors). When `openssl` is unavailable, the
//! tests skip cleanly with a printed reason.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use decompilation_craft::signatures::sigclient::{
    self, MAX_FRAME_BYTES, REQUEST_MAGIC, SigClientConfig,
};
use decompilation_craft::signatures::sigserver::{Scope, ServerOptions, SigServer, register};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("opencode").join(format!(
        "sigserver-tls-{tag}-{}",
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir scratch");
    dir
}

struct Certs {
    cert: PathBuf,
    key: PathBuf,
    ca: PathBuf,
    other_ca: PathBuf,
}

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Generate a local CA and a CA-signed server certificate with SANs
/// for 127.0.0.1, ::1 and localhost, plus an unrelated CA for negative
/// tests. webpki requires `CA:FALSE` on the end-entity certificate.
fn make_certs(dir: &PathBuf) -> Option<Certs> {
    if !openssl_available() {
        eprintln!("SKIP TLS tests: openssl not available");
        return None;
    }
    let make_ca = |name: &str, cn: &str| -> Option<PathBuf> {
        let cert = dir.join(format!("{name}.pem"));
        let key = dir.join(format!("{name}.key"));
        let out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
                "-days",
                "1",
                "-subj",
                &format!("/CN={cn}"),
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ])
            .output()
            .expect("openssl req CA");
        assert!(
            out.status.success(),
            "openssl req CA failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Some(cert)
    };
    let ca = make_ca("ca", "sigserver-test-ca")?;
    let ca_key = dir.join("ca.key");
    let csr = dir.join("server.csr");
    let cert = dir.join("server.pem");
    let key = dir.join("server.key");
    let out = Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
            "-subj",
            "/CN=localhost",
        ])
        .output()
        .expect("openssl req server");
    assert!(
        out.status.success(),
        "openssl req server failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ext = dir.join("server.ext");
    std::fs::write(
        &ext,
        "subjectAltName=IP:127.0.0.1,IP:::1,DNS:localhost\n\
         keyUsage=critical,digitalSignature,keyEncipherment\n\
         extendedKeyUsage=serverAuth\n\
         basicConstraints=critical,CA:FALSE\n",
    )
    .expect("write ext");
    let out = Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext.to_str().unwrap(),
        ])
        .output()
        .expect("openssl x509 sign");
    assert!(
        out.status.success(),
        "openssl x509 sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let other_ca = make_ca("wrong", "wrong-ca")?;
    Some(Certs {
        cert,
        key,
        ca,
        other_ca,
    })
}

fn ipv6_loopback() -> bool {
    TcpListener::bind("[::1]:0").is_ok()
}

struct TestServer {
    dir: PathBuf,
    addrs: Vec<SocketAddr>,
    bound: decompilation_craft::signatures::sigserver::BoundServer,
}

impl TestServer {
    fn start(bind: &str, certs: Option<&Certs>, token: Option<&str>) -> Option<Self> {
        let dir = scratch("srv");
        let (cert, key) = match certs {
            Some(c) => (Some(c.cert.clone()), Some(c.key.clone())),
            None => (None, None),
        };
        let options = ServerOptions {
            bind: bind.to_string(),
            db_dir: dir.clone(),
            token: token.map(str::to_string),
            timeout_ms: 5000,
            max_workers: 4,
            cert,
            key,
            ..ServerOptions::default()
        };
        let server = SigServer::new(options).ok()?;
        let bound = match server.bind() {
            Ok(b) => b,
            Err(e) => {
                eprintln!("SKIP bind {bind}: {e}");
                return None;
            }
        };
        let addrs = bound.addrs().to_vec();
        Some(Self { dir, addrs, bound })
    }

    fn addr(&self, ipv6: bool) -> SocketAddr {
        *self
            .addrs
            .iter()
            .find(|a| a.is_ipv6() == ipv6)
            .expect("listener for family")
    }

    fn cfg(&self, addr: SocketAddr, ca: Option<&PathBuf>, tls: bool) -> SigClientConfig {
        SigClientConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            timeout_ms: 5000,
            team: Some("tls-team".into()),
            user: Some("alice".into()),
            token: None,
            tls,
            ca_cert: ca.cloned(),
            server_name: None,
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.bound.shutdown();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn send_plaintext(addr: SocketAddr, frame: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    s.set_write_timeout(Some(Duration::from_secs(2)))
        .expect("write timeout");
    s.write_all(frame).ok();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

const KEY_A: &[u8] = b"\x55\x48\x89\xe5\x53\xc3";
const KEY_B: &[u8] = b"\x48\x83\xec\x20\xe8\x00\x00\x00\x00\xc3";

#[test]
fn tls_ipv4_ipv6_shared_team_and_personal_override() {
    let Some(certs) = make_certs(&scratch("certs")) else {
        return;
    };
    if !ipv6_loopback() {
        eprintln!("SKIP IPv6 loopback unavailable");
        return;
    }
    let server = TestServer::start("127.0.0.1:0,[::1]:0", Some(&certs), None)
        .expect("start TLS server on IPv4 + IPv6");
    let cfg_v4 = server.cfg(server.addr(false), Some(&certs.ca), true);
    let _cfg_v6 = server.cfg(server.addr(true), Some(&certs.ca), true);
    let cfg_bob = SigClientConfig {
        user: Some("bob".into()),
        ..cfg_v4.clone()
    };

    // Shared team DB over TLS: alice (IPv4) registers, bob (IPv6) reads.
    register(
        &cfg_v4,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "tls_malloc",
        "void *malloc(size_t)",
        "",
    )
    .expect("register over IPv4 TLS");
    assert_eq!(
        sigclient::lookup(&cfg_bob.clone().with_host_v6(server.addr(true)), KEY_A)
            .expect("IPv6 TLS lookup")[0]
            .name,
        "tls_malloc",
        "TLS IPv4 write visible to IPv6 client in same team"
    );

    // Reverse direction: bob (IPv6) registers, alice (IPv4) reads.
    register(
        &cfg_bob.with_host_v6(server.addr(true)),
        Scope::Team,
        &sigclient::function_hash(KEY_B),
        "tls_free",
        "void free(void*)",
        "",
    )
    .expect("register over IPv6 TLS");
    assert_eq!(
        sigclient::lookup(&cfg_v4, KEY_B).expect("IPv4 TLS lookup")[0].name,
        "tls_free",
        "TLS IPv6 write visible to IPv4 client in same team"
    );

    // Personal override wins over the shared team DB over TLS.
    register(
        &cfg_bob,
        Scope::User,
        &sigclient::function_hash(KEY_A),
        "bob_tls_override",
        "",
        "",
    )
    .expect("personal override over TLS");
    assert_eq!(
        sigclient::lookup(&cfg_bob, KEY_A).expect("bob TLS")[0].name,
        "bob_tls_override"
    );
    assert_eq!(
        sigclient::lookup(&cfg_v4, KEY_A).expect("alice TLS")[0].name,
        "tls_malloc"
    );
}

trait HostV6 {
    fn with_host_v6(&self, addr: SocketAddr) -> Self;
}
impl HostV6 for SigClientConfig {
    fn with_host_v6(&self, addr: SocketAddr) -> Self {
        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
            ..self.clone()
        }
    }
}

#[test]
fn tls_verification_rejects_wrong_or_missing_ca() {
    let Some(certs) = make_certs(&scratch("certs")) else {
        return;
    };
    let server = TestServer::start("127.0.0.1:0", Some(&certs), None).expect("TLS server");
    let base = server.cfg(server.addr(false), Some(&certs.ca), true);

    let wrong = SigClientConfig {
        ca_cert: Some(certs.other_ca.clone()),
        ..base.clone()
    };
    let err = sigclient::lookup(&wrong, KEY_A).unwrap_err();
    assert!(
        err.contains("TLS handshake") || err.contains("certificate"),
        "wrong CA must fail verification: {err}"
    );

    let no_ca = SigClientConfig {
        ca_cert: None,
        ..base.clone()
    };
    let err = sigclient::lookup(&no_ca, KEY_A).unwrap_err();
    assert!(
        err.contains("TLS handshake") || err.contains("certificate"),
        "no CA must fail verification of self-signed cert: {err}"
    );

    let wrong_name = SigClientConfig {
        server_name: Some("wrong.invalid".into()),
        ..base.clone()
    };
    assert!(
        sigclient::lookup(&wrong_name, KEY_A).is_err(),
        "hostname mismatch must fail verification"
    );

    // Valid CA succeeds.
    assert!(
        sigclient::lookup(&base, KEY_A)
            .expect("valid TLS lookup")
            .is_empty()
    );
}

#[test]
fn plaintext_client_rejected_by_tls_server_and_tls_client_rejected_by_plaintext_server() {
    let Some(certs) = make_certs(&scratch("certs")) else {
        return;
    };
    let tls_server = TestServer::start("127.0.0.1:0", Some(&certs), None).expect("TLS server");
    let mut legacy_frame = Vec::new();
    legacy_frame.extend_from_slice(&REQUEST_MAGIC);
    legacy_frame.extend_from_slice(&32u32.to_le_bytes());
    legacy_frame.extend_from_slice(&sigclient::function_hash(KEY_A));
    let resp = send_plaintext(tls_server.addr(false), &legacy_frame);
    assert!(
        resp.is_empty(),
        "plaintext client must get no LUMR from TLS server"
    );
    let plain_cfg = SigClientConfig {
        tls: false,
        ..tls_server.cfg(tls_server.addr(false), Some(&certs.ca), false)
    };
    assert!(
        sigclient::lookup(&plain_cfg, KEY_A)
            .expect("clean EOF from TLS server is treated as no matches")
            .is_empty(),
        "plaintext lookup against TLS server must not return any match"
    );

    let plain_server = TestServer::start("127.0.0.1:0", None, None).expect("plaintext server");
    let tls_cfg = plain_server.cfg(plain_server.addr(false), Some(&certs.ca), true);
    let err = sigclient::lookup(&tls_cfg, KEY_A).unwrap_err();
    assert!(
        err.contains("TLS handshake"),
        "TLS-required client must not downgrade to plaintext: {err}"
    );
    // Without TLS, same plaintext server works (backward compatibility).
    let plain_cfg = SigClientConfig {
        tls: false,
        ..plain_server.cfg(plain_server.addr(false), None, false)
    };
    assert!(
        sigclient::lookup(&plain_cfg, KEY_A)
            .expect("plaintext lookup")
            .is_empty()
    );
}

#[test]
fn oversized_frame_rejected_over_tls_and_cert_key_pair_required() {
    let Some(certs) = make_certs(&scratch("certs")) else {
        return;
    };
    // One of cert/key alone is rejected.
    let db = scratch("partial");
    assert!(
        SigServer::new(ServerOptions {
            db_dir: db.clone(),
            cert: Some(certs.cert.clone()),
            key: None,
            ..ServerOptions::default()
        })
        .err()
        .expect("cert without key rejected")
        .contains("--sigserver-key")
    );
    assert!(
        SigServer::new(ServerOptions {
            db_dir: db.clone(),
            cert: None,
            key: Some(certs.key.clone()),
            ..ServerOptions::default()
        })
        .err()
        .expect("key without cert rejected")
        .contains("--sigserver-cert")
    );
    let _ = std::fs::remove_dir_all(&db);

    let server = TestServer::start("127.0.0.1:0", Some(&certs), None).expect("TLS server");
    let cfg = server.cfg(server.addr(false), Some(&certs.ca), true);
    register(
        &cfg,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "survived",
        "",
        "",
    )
    .expect("TLS register");

    // Oversized declared frame length inside TLS: rejected before payload allocation.
    let mut oversize = Vec::new();
    oversize.extend_from_slice(&REQUEST_MAGIC);
    oversize.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
    let mut stream = sigclient::open_stream(&cfg, Duration::from_secs(3)).expect("TLS connect");
    stream.write_all(&oversize).expect("write oversize frame");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    assert!(reply.is_empty(), "oversized TLS frame must be rejected");
    assert_eq!(
        sigclient::lookup(&cfg, KEY_A).expect("server alive")[0].name,
        "survived"
    );
}
