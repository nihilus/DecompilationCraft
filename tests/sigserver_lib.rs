//! Integration tests for `src/signatures/sigserver.rs`:
//! real std TCP listeners on IPv4 (127.0.0.1:0) and IPv6 ([::1]:0),
//! shared team / personal / public namespaces, dual-stack binding,
//! legacy client compatibility, auth, hostile input and validation.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use decompilation_craft::signatures::sigclient::{
    self, ANONYMOUS_USER, EXT_MAGIC, MAX_FRAME_BYTES, MAX_MATCHES, MAX_NAME_BYTES, MAX_PEM_BYTES,
    MAX_PROTOTYPE_BYTES, OP_LOOKUP, PUBLIC_TEAM, REQUEST_MAGIC, RESPONSE_MAGIC, STATUS_ERROR,
    STATUS_NO_MATCH, SigClientConfig, SigMatch,
};
use decompilation_craft::signatures::sigserver::{
    BoundServer, MAX_ENTRIES_PER_NAMESPACE, MAX_METADATA_BYTES, Scope, ServerOptions, SigServer,
    SignatureRecord, SignatureStore, extended_call, list, ping, register, validate_namespace_name,
};

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_db(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("opencode").join(format!(
        "sigserver-srv-{tag}-{}",
        DB_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

struct TestServer {
    _db: PathBuf,
    bound: BoundServer,
    options: ServerOptions,
}

impl TestServer {
    fn start(bind: &str, token: Option<&str>) -> Option<Self> {
        let db = temp_db("test");
        let options = ServerOptions {
            bind: bind.to_string(),
            db_dir: db.clone(),
            token: token.map(str::to_string),
            timeout_ms: 1000,
            max_workers: 4,
            ..ServerOptions::default()
        };
        let server = SigServer::new(options.clone()).expect("create server");
        let bound = match server.bind() {
            Ok(b) => b,
            Err(e) => {
                eprintln!("skip bind {bind}: {e}");
                let _ = std::fs::remove_dir_all(&db);
                return None;
            }
        };
        Some(Self {
            _db: db,
            bound,
            options,
        })
    }

    fn store(&self) -> SignatureStore {
        SignatureStore::open(&self.options.db_dir).expect("open shared DB")
    }

    fn config(
        &self,
        addr: std::net::SocketAddr,
        team: &str,
        user: &str,
        token: Option<&str>,
    ) -> SigClientConfig {
        SigClientConfig {
            host: addr.ip().to_string(),
            port: addr.port(),
            timeout_ms: 2000,
            team: Some(team.to_string()),
            user: Some(user.to_string()),
            token: token.map(str::to_string),
            ..SigClientConfig::default()
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.bound.shutdown();
        let _ = std::fs::remove_dir_all(&self.options.db_dir);
    }
}

fn ipv6_loopback() -> Option<std::net::SocketAddr> {
    match TcpListener::bind("[::1]:0") {
        Ok(l) => Some(l.local_addr().expect("v6 local addr")),
        Err(e) => {
            eprintln!("SKIP IPv6 loopback unavailable: {e}");
            None
        }
    }
}

const KEY_A: &[u8] = b"\x55\x48\x89\xe5\x53\xc3";
const KEY_B: &[u8] = b"\x48\x83\xec\x20\xe8\x00\x00\x00\x00\xc3";
const KEY_C: &[u8] = b"\x90\x90\xc3";

fn addr_for(bound: &BoundServer, ipv6: bool) -> std::net::SocketAddr {
    *bound
        .addrs()
        .iter()
        .find(|a| a.is_ipv6() == ipv6)
        .expect("listener for family")
}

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

fn run_cli(args: &[&str]) -> std::process::Output {
    std::process::Command::new(bin_path())
        .args(args)
        .output()
        .expect("run decompilation-craft")
}

fn send_raw(addr: std::net::SocketAddr, frame: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("write timeout");
    stream.write_all(frame).expect("write");
    let mut out = Vec::new();
    // Hostile frames may be answered with a TCP reset instead of clean EOF.
    let _ = stream.read_to_end(&mut out);
    out
}

#[test]
fn shared_team_write_visible_to_another_user_and_personal_override_wins() {
    // Both IPv4 and IPv6 listeners share ONE store in one server instance.
    let Some(_v6) = ipv6_loopback() else { return };
    let server = TestServer::start("127.0.0.1:0,[::1]:0", None).expect("start dual listener");
    let v4 = addr_for(&server.bound, false);
    let _v6 = addr_for(&server.bound, true);
    assert_eq!(
        server.bound.addrs().len(),
        2,
        "one IPv4 + one IPv6 listener"
    );

    let cfg_a = server.config(v4, "teamT", "alice", None);
    let cfg_b = server.config(v4, "teamT", "bob", None);
    let cfg_u = server.config(v4, "teamU", "carol", None);
    let cfg_public = server.config(v4, PUBLIC_TEAM, ANONYMOUS_USER, None);

    // Public entry: visible in every team.
    register(
        &cfg_public,
        Scope::Team,
        &sigclient::function_hash(KEY_C),
        "public_free",
        "void free(void*)",
        "",
    )
    .expect("register public");

    // PROOF (shared team write): alice registers into teamT's shared DB;
    // bob (a different user in teamT) reads it immediately.
    register(
        &cfg_a,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "team_malloc",
        "void *malloc(size_t)",
        "team=teamT",
    )
    .expect("alice registers team signature");
    let bob = sigclient::lookup(&cfg_b, KEY_A).expect("bob lookup");
    assert_eq!(
        bob,
        vec![SigMatch {
            name: "team_malloc".into(),
            signature: "void *malloc(size_t)".into()
        }],
        "shared team DB: alice's write is visible to bob"
    );
    let carol = sigclient::lookup(&cfg_u, KEY_A).expect("carol lookup");
    assert!(carol.is_empty(), "teamU must not see teamT's signature");

    // Personal override for the SAME digest wins for bob only.
    register(
        &cfg_b,
        Scope::User,
        &sigclient::function_hash(KEY_A),
        "bob_custom_malloc",
        "void *bob_malloc(size_t)",
        "",
    )
    .expect("bob personal override");
    let bob = sigclient::lookup(&cfg_b, KEY_A).expect("bob lookup after override");
    assert_eq!(
        bob[0].name, "bob_custom_malloc",
        "personal override wins over shared team DB"
    );
    let alice = sigclient::lookup(&cfg_a, KEY_A).expect("alice lookup after bob override");
    assert_eq!(
        alice[0].name, "team_malloc",
        "bob's personal override does not affect alice"
    );

    // Full precedence chain on one digest: public < team < personal.
    register(
        &cfg_public,
        Scope::Team,
        &sigclient::function_hash(KEY_B),
        "public_key_b",
        "",
        "",
    )
    .expect("public KEY_B");
    assert_eq!(
        sigclient::lookup(&cfg_u, KEY_B).expect("teamU sees public")[0].name,
        "public_key_b"
    );
    register(
        &cfg_a,
        Scope::Team,
        &sigclient::function_hash(KEY_B),
        "team_key_b",
        "",
        "",
    )
    .expect("team KEY_B");
    assert_eq!(
        sigclient::lookup(&cfg_b, KEY_B).expect("team beats public")[0].name,
        "team_key_b"
    );
    register(
        &cfg_b,
        Scope::User,
        &sigclient::function_hash(KEY_B),
        "personal_key_b",
        "",
        "",
    )
    .expect("personal KEY_B");
    assert_eq!(
        sigclient::lookup(&cfg_b, KEY_B).expect("personal beats team")[0].name,
        "personal_key_b"
    );
    assert_eq!(
        sigclient::lookup(&cfg_a, KEY_B).expect("alice still sees team")[0].name,
        "team_key_b"
    );
    assert_eq!(
        sigclient::lookup(&cfg_u, KEY_B).expect("carol still sees public")[0].name,
        "public_key_b"
    );

    // Shared team file is ONE file for teamT, not per-user files.
    let team_file = server.options.db_dir.join("teams").join("teamT.jsonl");
    assert!(team_file.is_file(), "one shared team store exists");
    let team_contents = std::fs::read_to_string(&team_file).expect("read team store");
    assert!(team_contents.contains("team_malloc") && team_contents.contains("team_key_b"));
    assert!(
        server
            .options
            .db_dir
            .join("users")
            .join("teamT")
            .join("bob.jsonl")
            .is_file()
    );

    // Reload from disk preserves the shared and personal stores.
    let reloaded = SignatureStore::open(&server.options.db_dir).expect("reopen");
    let digest = sigclient::function_hash(KEY_A);
    assert_eq!(
        reloaded.lookup("teamT", "alice", &digest)[0].name,
        "team_malloc"
    );
    assert_eq!(
        reloaded.lookup("teamT", "bob", &digest)[0].name,
        "bob_custom_malloc"
    );
    assert!(reloaded.lookup("teamU", "carol", &digest).is_empty());

    let entries = list(&cfg_b).expect("list");
    assert!(entries.iter().any(|m| m.name == "team:teamT"));
    assert!(entries.iter().any(|m| m.name == "user:teamT/bob"));
    assert_eq!(ping(&cfg_b).expect("ping")[0].name, "pong");
}

#[test]
fn cross_ipv4_ipv6_visibility_in_both_directions() {
    let Some(_v6) = ipv6_loopback() else { return };
    let server = TestServer::start("127.0.0.1:0,[::1]:0", None).expect("start dual listener");
    let v4 = addr_for(&server.bound, false);
    let v6 = addr_for(&server.bound, true);
    let cfg_v4 = server.config(v4, "shared", "alice", None);
    let cfg_v6 = server.config(v6, "shared", "bob", None);

    // PROOF (IPv4 -> IPv6): registered over IPv4, queried over IPv6.
    register(
        &cfg_v4,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "from_ipv4",
        "int f4()",
        "",
    )
    .expect("register over IPv4");
    assert_eq!(
        sigclient::lookup(&cfg_v6, KEY_A).expect("IPv6 client sees IPv4 write")[0].name,
        "from_ipv4",
        "signature registered over IPv4 is visible to IPv6 client immediately"
    );

    // PROOF (IPv6 -> IPv4): registered over IPv6, queried over IPv4.
    register(
        &cfg_v6,
        Scope::Team,
        &sigclient::function_hash(KEY_B),
        "from_ipv6",
        "int f6()",
        "",
    )
    .expect("register over IPv6");
    assert_eq!(
        sigclient::lookup(&cfg_v4, KEY_B).expect("IPv4 client sees IPv6 write")[0].name,
        "from_ipv6",
        "signature registered over IPv6 is visible to IPv4 client immediately"
    );
}

#[test]
fn dual_stack_unspecified_v6_accepts_both_families_when_supported() {
    let Some(_v6) = ipv6_loopback() else { return };
    let Some(server) = TestServer::start("::", None) else {
        eprintln!("SKIP dual-stack :: unavailable on this OS");
        return;
    };
    let addr = addr_for(&server.bound, true);
    let dual = server.bound.dual_stack_ipv4();
    if dual != Some(true) {
        eprintln!("SKIP OS [::] socket is IPv6-only");
        return;
    }
    let cfg_v4 = server.config(
        std::net::SocketAddr::from(([127, 0, 0, 1], addr.port())),
        "ds",
        "a",
        None,
    );
    let cfg_v6 = server.config(addr, "ds", "b", None);
    register(
        &cfg_v4,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "ds_from_v4",
        "",
        "",
    )
    .expect("register over IPv4 on ::");
    assert_eq!(
        sigclient::lookup(&cfg_v6, KEY_A).expect("v6 on ::")[0].name,
        "ds_from_v4"
    );
    register(
        &cfg_v6,
        Scope::Team,
        &sigclient::function_hash(KEY_B),
        "ds_from_v6",
        "",
        "",
    )
    .expect("register over IPv6 on ::");
    assert_eq!(
        sigclient::lookup(&cfg_v4, KEY_B).expect("v4 on ::")[0].name,
        "ds_from_v6"
    );
}

#[test]
fn legacy_client_frame_is_backward_compatible() {
    let Some(server) = TestServer::start("127.0.0.1:0", None) else {
        return;
    };
    let addr = addr_for(&server.bound, false);
    let cfg_public = server.config(addr, PUBLIC_TEAM, ANONYMOUS_USER, None);
    // Seed the public DB via the extended client, then query with the
    // untouched legacy 32-byte digest request.
    register(
        &cfg_public,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "legacy_strcpy",
        "char *strcpy(char*,const char*)",
        "",
    )
    .expect("seed public DB");

    let legacy = SigClientConfig {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        timeout_ms: 2000,
        ..SigClientConfig::default()
    };
    let matches = sigclient::lookup(&legacy, KEY_A).expect("legacy lookup");
    assert_eq!(matches[0].name, "legacy_strcpy");
    assert_eq!(matches[0].signature, "char *strcpy(char*,const char*)");

    // Verify on the wire that a config with no identity sends the
    // exact original 32-byte LUM1 frame.
    let mut expected = Vec::new();
    expected.extend_from_slice(&REQUEST_MAGIC);
    expected.extend_from_slice(&32u32.to_le_bytes());
    expected.extend_from_slice(&sigclient::function_hash(KEY_A));
    let response = send_raw(addr, &expected);
    let (decoded, _) = sigclient::decode_response_frame(&response).expect("decode LUMR");
    assert_eq!(decoded[0].name, "legacy_strcpy");

    // And an identity-bearing config sends the LX1 extension.
    let mut ext = Vec::new();
    ext.extend_from_slice(&sigclient::function_hash(KEY_A));
    ext.extend_from_slice(&EXT_MAGIC);
    ext.push(OP_LOOKUP);
    for field in ["teamT", "alice", ""] {
        ext.extend_from_slice(&(field.len() as u16).to_le_bytes());
        ext.extend_from_slice(field.as_bytes());
    }
    let frame = sigclient::encode_frame(&REQUEST_MAGIC, &ext).expect("encode extended");
    let response = send_raw(addr, &frame);
    let (decoded, _) =
        sigclient::decode_response_frame(&response).expect("decode extended response");
    assert_eq!(
        decoded[0].name, "legacy_strcpy",
        "public visible from teamT"
    );
}

#[test]
fn malformed_and_oversized_requests_are_rejected_without_crash() {
    let Some(server) = TestServer::start("127.0.0.1:0", None) else {
        return;
    };
    let addr = addr_for(&server.bound, false);
    let cfg = server.config(addr, "teamT", "alice", None);
    register(
        &cfg,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "survivor",
        "",
        "",
    )
    .expect("seed");

    // Oversized declared frame length: must not allocate or crash.
    let mut oversize = Vec::new();
    oversize.extend_from_slice(&REQUEST_MAGIC);
    oversize.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
    assert!(
        send_raw(addr, &oversize).is_empty(),
        "oversize frame is closed"
    );

    // Bad magic, truncated header, empty payload, bad extended magic,
    // unknown op, oversized u16 field, trailing bytes on lookup.
    assert!(send_raw(addr, b"NOPE\x08\x00\x00\x00abcdefgh").is_empty());
    assert!(send_raw(addr, b"LUM1").is_empty());
    let empty_payload = send_raw(addr, b"LUM1\x00\x00\x00\x00");
    assert!(
        empty_payload.is_empty()
            || sigclient::decode_frame(&empty_payload, &RESPONSE_MAGIC).is_ok_and(|(p, _)| {
                sigclient::parse_status_payload(p).is_ok_and(|(status, m)| {
                    status == STATUS_ERROR && m.first().is_some_and(|e| e.name == "BAD_REQUEST")
                })
            }),
        "empty payload is rejected"
    );

    let mut bad_ext = Vec::new();
    bad_ext.extend_from_slice(&[0u8; 32]);
    bad_ext.extend_from_slice(b"BAD!");
    bad_ext.push(OP_LOOKUP);
    let bad_frame = sigclient::encode_frame(&REQUEST_MAGIC, &bad_ext).expect("encode");
    let resp = send_raw(addr, &bad_frame);
    let (parsed, _) = sigclient::decode_frame(&resp, &RESPONSE_MAGIC).expect("error frame");
    let (status, records) = sigclient::parse_status_payload(parsed).expect("parse status");
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(records[0].name, "BAD_REQUEST");

    let mut unknown_op = Vec::new();
    unknown_op.extend_from_slice(&[0u8; 32]);
    unknown_op.extend_from_slice(&EXT_MAGIC);
    unknown_op.push(99);
    for field in ["teamT", "alice", ""] {
        unknown_op.extend_from_slice(&(field.len() as u16).to_le_bytes());
        unknown_op.extend_from_slice(field.as_bytes());
    }
    let resp = send_raw(
        addr,
        &sigclient::encode_frame(&REQUEST_MAGIC, &unknown_op).expect("encode"),
    );
    let (parsed, _) = sigclient::decode_frame(&resp, &RESPONSE_MAGIC).expect("error frame");
    let (status, records) = sigclient::parse_status_payload(parsed).expect("parse status");
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(records[0].name, "BAD_REQUEST");

    let mut huge_field = Vec::new();
    huge_field.extend_from_slice(&[0u8; 32]);
    huge_field.extend_from_slice(&EXT_MAGIC);
    huge_field.push(OP_LOOKUP);
    huge_field.extend_from_slice(&4097u16.to_le_bytes());
    let resp = send_raw(
        addr,
        &sigclient::encode_frame(&REQUEST_MAGIC, &huge_field).expect("encode"),
    );
    let (parsed, _) = sigclient::decode_frame(&resp, &RESPONSE_MAGIC).expect("error frame");
    let (status, records) = sigclient::parse_status_payload(parsed).expect("parse status");
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(records[0].name, "BAD_REQUEST");

    // Server still serves valid lookups after all hostile input.
    assert_eq!(
        sigclient::lookup(&cfg, KEY_A).expect("still alive")[0].name,
        "survivor"
    );
    // Malformed response status check on client side (error status parsed only by extended helper).
    assert!(
        sigclient::parse_response_payload(
            &sigclient::encode_status_payload(
                STATUS_ERROR,
                &[SigMatch {
                    name: "E".into(),
                    signature: "x".into()
                }]
            )
            .expect("encode error payload")
        )
        .is_err(),
        "legacy parser rejects STATUS_ERROR"
    );
    assert_eq!(
        sigclient::parse_status_payload(
            &sigclient::encode_status_payload(STATUS_NO_MATCH, &[]).expect("encode empty")
        )
        .expect("parse empty")
        .0,
        STATUS_NO_MATCH
    );
    // Sanity: extended_call error surfaces as Err with the code.
    let err = extended_call(
        &cfg,
        &[0u8; 32],
        99,
        sigclient::SigNamespace {
            team: "teamT",
            user: "alice",
            token: "",
        },
        &[],
    )
    .unwrap_err();
    assert!(err.contains("BAD_REQUEST"), "{err}");
}

#[test]
fn namespace_name_validation_rejects_path_traversal() {
    for bad in [
        "",
        ".",
        "..",
        "../escape",
        "a/b",
        "a\\b",
        "team/sub",
        "bad name",
        "nul\0x",
        "äöü",
        &"x".repeat(65),
    ] {
        assert!(
            validate_namespace_name(bad).is_err(),
            "{bad:?} must be rejected"
        );
    }
    for good in ["public", "team_A-1.2", "alice", "x".repeat(64).as_str()] {
        assert!(
            validate_namespace_name(good).is_ok(),
            "{good:?} must be accepted"
        );
    }

    let Some(server) = TestServer::start("127.0.0.1:0", None) else {
        return;
    };
    let addr = addr_for(&server.bound, false);
    for (team, user) in [
        ("../evil", "alice"),
        ("teamT", "../evil"),
        ("teamT", "a/b"),
        ("..", ".."),
    ] {
        let cfg = server.config(addr, team, user, None);
        let err = register(
            &cfg,
            Scope::Team,
            &sigclient::function_hash(KEY_A),
            "bad",
            "",
            "",
        )
        .expect_err("malformed namespace rejected on wire");
        assert!(
            err.contains("NAMESPACE"),
            "expected NAMESPACE error, got {err}"
        );
    }
    assert!(
        !server.options.db_dir.join("evil.jsonl").exists(),
        "no file escaped the DB directory"
    );
    assert_eq!(
        server.store().list_namespaces().len(),
        0,
        "no namespaces created"
    );
}

#[test]
fn shared_token_and_team_tokens_enforce_auth() {
    let Some(server) = TestServer::start("127.0.0.1:0", Some("admin-secret")) else {
        return;
    };
    let addr = addr_for(&server.bound, false);
    let no_token = server.config(addr, "teamT", "alice", None);
    let wrong = server.config(addr, "teamT", "alice", Some("wrong"));
    let ok = server.config(addr, "teamT", "alice", Some("admin-secret"));

    let legacy_err = sigclient::lookup(
        &SigClientConfig {
            host: "127.0.0.1".into(),
            port: addr.port(),
            timeout_ms: 2000,
            ..SigClientConfig::default()
        },
        KEY_A,
    )
    .unwrap_err();
    assert!(
        legacy_err.contains("unknown response status 2"),
        "legacy request refused when token required: {legacy_err}"
    );
    assert!(
        register(
            &no_token,
            Scope::Team,
            &sigclient::function_hash(KEY_A),
            "x",
            "",
            ""
        )
        .unwrap_err()
        .contains("AUTH")
    );
    assert!(
        register(
            &wrong,
            Scope::Team,
            &sigclient::function_hash(KEY_A),
            "x",
            "",
            ""
        )
        .unwrap_err()
        .contains("AUTH")
    );
    register(
        &ok,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "secret_fn",
        "",
        "",
    )
    .expect("authenticated write");
    assert_eq!(
        sigclient::lookup(&ok, KEY_A).expect("authenticated read")[0].name,
        "secret_fn"
    );
    assert!(sigclient::lookup(&no_token, KEY_A).is_err());
}

#[test]
fn team_token_in_db_file_isolated_per_team() {
    let db = temp_db("teamtokens");
    std::fs::create_dir_all(&db).expect("mkdir");
    std::fs::write(
        db.join("tokens.jsonl"),
        "{\"t\":\"alpha\",\"k\":\"alpha-key\"}\n",
    )
    .expect("tokens");
    let options = ServerOptions {
        bind: "127.0.0.1:0".to_string(),
        db_dir: db.clone(),
        token: None,
        timeout_ms: 1000,
        max_workers: 4,
        ..ServerOptions::default()
    };
    let server = SigServer::new(options.clone()).expect("server");
    let bound = server.bind().expect("bind");
    let addr = bound.addrs()[0];
    let alpha = SigClientConfig {
        host: "127.0.0.1".into(),
        port: addr.port(),
        timeout_ms: 2000,
        team: Some("alpha".into()),
        user: Some("alice".into()),
        token: Some("alpha-key".into()),
        ..SigClientConfig::default()
    };
    let beta = SigClientConfig {
        host: "127.0.0.1".into(),
        port: addr.port(),
        timeout_ms: 2000,
        team: Some("beta".into()),
        user: Some("bob".into()),
        token: None,
        ..SigClientConfig::default()
    };

    register(
        &alpha,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "alpha_only",
        "",
        "",
    )
    .expect("alpha write");
    assert_eq!(
        sigclient::lookup(&alpha, KEY_A).expect("alpha read")[0].name,
        "alpha_only"
    );
    assert!(
        sigclient::lookup(&beta, KEY_A)
            .expect("beta cannot see alpha")
            .is_empty()
    );
    drop(bound);
    let _ = std::fs::remove_dir_all(&db);
}

#[test]
fn client_config_from_env_carries_user_team_token() {
    static ENV_LOCK: Mutex<()> = Mutex::new(());
    let _guard = ENV_LOCK.lock().expect("env lock");
    let vars = [
        sigclient::ENV_SIGCLIENT_VAR,
        sigclient::ENV_SIGCLIENT_USER_VAR,
        sigclient::ENV_SIGCLIENT_TEAM_VAR,
        sigclient::ENV_SIGCLIENT_TOKEN_VAR,
        sigclient::ENV_SIGCLIENT_TIMEOUT_VAR,
    ];
    let saved: Vec<_> = vars.iter().map(|v| std::env::var_os(v)).collect();
    let restore = || {
        for (v, old) in vars.iter().zip(saved.iter()) {
            unsafe {
                match old {
                    Some(val) => std::env::set_var(v, val),
                    None => std::env::remove_var(v),
                }
            }
        }
    };

    let Some(server) = TestServer::start("127.0.0.1:0", None) else {
        restore();
        return;
    };
    let addr = addr_for(&server.bound, false);
    unsafe {
        std::env::set_var(
            sigclient::ENV_SIGCLIENT_VAR,
            format!("127.0.0.1:{}", addr.port()),
        );
        std::env::set_var(sigclient::ENV_SIGCLIENT_USER_VAR, "alice");
        std::env::set_var(sigclient::ENV_SIGCLIENT_TEAM_VAR, "teamT");
        std::env::remove_var(sigclient::ENV_SIGCLIENT_TOKEN_VAR);
    }
    let cfg = sigclient::config_from_env().expect("env config");
    assert_eq!(cfg.team.as_deref(), Some("teamT"));
    assert_eq!(cfg.user.as_deref(), Some("alice"));
    assert_eq!(cfg.token, None);
    register(
        &cfg,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "env_fn",
        "",
        "",
    )
    .expect("register via env identity");
    let matches = sigclient::lookup_from_env(KEY_A).expect("env lookup");
    assert_eq!(matches[0].name, "env_fn");
    restore();
}

#[test]
fn legacy_lookup_refused_when_public_team_token_configured() {
    let db = temp_db("publictoken");
    std::fs::create_dir_all(&db).expect("mkdir");
    std::fs::write(
        db.join("tokens.jsonl"),
        "{\"t\":\"public\",\"k\":\"public-secret\"}\n",
    )
    .expect("tokens");
    let options = ServerOptions {
        bind: "127.0.0.1:0".to_string(),
        db_dir: db.clone(),
        token: None,
        timeout_ms: 1000,
        max_workers: 4,
        ..ServerOptions::default()
    };
    let server = SigServer::new(options).expect("server");
    let bound = server.bind().expect("bind");
    let addr = bound.addrs()[0];
    let authed = SigClientConfig {
        host: "127.0.0.1".into(),
        port: addr.port(),
        timeout_ms: 2000,
        team: Some(PUBLIC_TEAM.into()),
        user: Some(ANONYMOUS_USER.into()),
        token: Some("public-secret".into()),
        ..SigClientConfig::default()
    };
    let unauth = SigClientConfig {
        token: None,
        ..authed.clone()
    };
    register(
        &authed,
        Scope::Team,
        &sigclient::function_hash(KEY_A),
        "public_secret_fn",
        "",
        "",
    )
    .expect("authenticated seed");

    let legacy = SigClientConfig {
        host: "127.0.0.1".into(),
        port: addr.port(),
        timeout_ms: 2000,
        ..SigClientConfig::default()
    };
    let err = sigclient::lookup(&legacy, KEY_A).unwrap_err();
    assert!(err.contains("unknown response status 2"), "{err}");

    let frame =
        sigclient::encode_request_frame(&sigclient::function_hash(KEY_A)).expect("legacy frame");
    let response = send_raw(addr, &frame);
    let (parsed, _) = sigclient::decode_frame(&response, &RESPONSE_MAGIC).expect("error frame");
    let (status, records) = sigclient::parse_status_payload(parsed).expect("parse status");
    assert_eq!(status, STATUS_ERROR);
    assert_eq!(records[0].name, "AUTH");

    let unauth_err = extended_call(
        &unauth,
        &sigclient::function_hash(KEY_A),
        OP_LOOKUP,
        sigclient::SigNamespace {
            team: PUBLIC_TEAM,
            user: ANONYMOUS_USER,
            token: "",
        },
        &[],
    )
    .unwrap_err();
    assert!(unauth_err.contains("AUTH"), "{unauth_err}");
    assert_eq!(
        sigclient::lookup(&authed, KEY_A).expect("token lookup")[0].name,
        "public_secret_fn"
    );
    drop(bound);
    let _ = std::fs::remove_dir_all(&db);
}

#[test]
fn db_load_revalidates_fields_and_enforces_entry_cap() {
    use std::fmt::Write as _;

    let digest_hex = "00".repeat(32);
    let huge_meta = "m".repeat(MAX_METADATA_BYTES + 1);
    let huge_proto = "p".repeat(MAX_PROTOTYPE_BYTES + 1);
    let huge_name = "n".repeat(MAX_NAME_BYTES + 1);
    let cases = [
        (
            "metadata cap",
            format!("{{\"d\":\"{digest_hex}\",\"n\":\"ok\",\"s\":\"\",\"m\":\"{huge_meta}\"}}"),
            "metadata length",
        ),
        (
            "metadata control",
            format!("{{\"d\":\"{digest_hex}\",\"n\":\"ok\",\"s\":\"\",\"m\":\"line\\nbreak\"}}"),
            "metadata contains a control character",
        ),
        (
            "prototype cap",
            format!("{{\"d\":\"{digest_hex}\",\"n\":\"ok\",\"s\":\"{huge_proto}\",\"m\":\"\"}}"),
            "prototype length",
        ),
        (
            "name cap",
            format!("{{\"d\":\"{digest_hex}\",\"n\":\"{huge_name}\",\"s\":\"\",\"m\":\"\"}}"),
            "name length",
        ),
        (
            "empty name",
            format!("{{\"d\":\"{digest_hex}\",\"n\":\"\",\"s\":\"\",\"m\":\"\"}}"),
            "empty name",
        ),
    ];
    for (label, line, expected) in cases {
        let dir = temp_db("loadvalidation");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("public.jsonl"), format!("{line}\n")).expect("write db");
        let err = SignatureStore::open(&dir)
            .err()
            .unwrap_or_else(|| panic!("{label} must be rejected"));
        assert!(err.contains(expected), "{label}: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    let dir = temp_db("loadentrycap");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let mut text = String::new();
    for i in 0..=MAX_ENTRIES_PER_NAMESPACE {
        writeln!(
            text,
            "{{\"d\":\"{:064x}\",\"n\":\"x\",\"s\":\"\",\"m\":\"\"}}",
            i
        )
        .expect("write line");
    }
    std::fs::write(dir.join("public.jsonl"), text).expect("write oversized db");
    let err = SignatureStore::open(&dir)
        .err()
        .expect("entry cap must be enforced on load");
    assert!(
        err.contains(&MAX_ENTRIES_PER_NAMESPACE.to_string()),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn registration_caps_matches_per_digest() {
    use std::fmt::Write as _;

    let dir = temp_db("matchcap");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let digest = sigclient::function_hash(KEY_A);
    let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let mut text = String::new();
    for i in 0..MAX_MATCHES {
        writeln!(
            text,
            "{{\"d\":\"{digest_hex}\",\"n\":\"n{i}\",\"s\":\"\",\"m\":\"\"}}"
        )
        .expect("write line");
    }
    std::fs::write(dir.join("public.jsonl"), text).expect("write db");
    let store = SignatureStore::open(&dir).expect("open capped db");
    assert_eq!(
        store.lookup(PUBLIC_TEAM, ANONYMOUS_USER, &digest).len(),
        MAX_MATCHES
    );
    let err = store
        .register(
            PUBLIC_TEAM,
            ANONYMOUS_USER,
            Scope::Team,
            SignatureRecord {
                digest,
                name: "overflow".into(),
                signature: String::new(),
                metadata: String::new(),
            },
        )
        .unwrap_err();
    assert!(err.contains("full"), "{err}");
    store
        .register(
            PUBLIC_TEAM,
            ANONYMOUS_USER,
            Scope::Team,
            SignatureRecord {
                digest,
                name: "n0".into(),
                signature: String::new(),
                metadata: String::new(),
            },
        )
        .expect("identical record stays idempotent at the cap");
    assert_eq!(
        store.lookup(PUBLIC_TEAM, ANONYMOUS_USER, &digest).len(),
        MAX_MATCHES
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oversized_response_is_reported_as_io_error() {
    let Some(server) = TestServer::start("127.0.0.1:0", None) else {
        return;
    };
    let addr = addr_for(&server.bound, false);
    let cfg = server.config(addr, "teamT", "alice", None);
    let digest = sigclient::function_hash(KEY_A);
    for i in 0..10 {
        let name = format!("n{i}_{}", "a".repeat(4000));
        let signature = "b".repeat(4000);
        register(&cfg, Scope::Team, &digest, &name, &signature, "").expect("seed large match");
    }
    let err = extended_call(
        &cfg,
        &digest,
        OP_LOOKUP,
        sigclient::SigNamespace {
            team: "teamT",
            user: "alice",
            token: "",
        },
        &[],
    )
    .unwrap_err();
    assert!(err.contains("IO"), "{err}");
    assert!(err.contains("exceeds cap"), "{err}");
    assert_eq!(ping(&cfg).expect("server alive")[0].name, "pong");
}

#[test]
fn slow_trickle_client_hits_total_connection_deadline() {
    let db = temp_db("deadline");
    let options = ServerOptions {
        bind: "127.0.0.1:0".to_string(),
        db_dir: db.clone(),
        timeout_ms: 5000,
        total_timeout_ms: 300,
        max_workers: 2,
        ..ServerOptions::default()
    };
    let server = SigServer::new(options).expect("server");
    let bound = server.bind().expect("bind");
    let addr = bound.addrs()[0];

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("write timeout");
    let mut header = [0u8; 8];
    header[..4].copy_from_slice(&REQUEST_MAGIC);
    header[4..].copy_from_slice(&32u32.to_le_bytes());
    stream.write_all(&header).expect("write header");
    stream.write_all(&[0u8]).expect("write partial payload");
    let started = Instant::now();
    let mut byte = [0u8; 1];
    let _ = stream.read(&mut byte);
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(150),
        "connection closed before total deadline: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(2000),
        "total connection deadline not enforced: {elapsed:?}"
    );

    let cfg = SigClientConfig {
        host: "127.0.0.1".into(),
        port: addr.port(),
        timeout_ms: 2000,
        team: Some(PUBLIC_TEAM.into()),
        user: Some(ANONYMOUS_USER.into()),
        ..SigClientConfig::default()
    };
    assert_eq!(ping(&cfg).expect("ping after deadline")[0].name, "pong");
    drop(bound);
    let _ = std::fs::remove_dir_all(&db);
}

#[test]
fn worker_limit_is_global_across_listeners() {
    let db = temp_db("globalworkers");
    let options = ServerOptions {
        bind: "127.0.0.1:0,127.0.0.1:0".to_string(),
        db_dir: db.clone(),
        timeout_ms: 900,
        max_workers: 1,
        ..ServerOptions::default()
    };
    let server = SigServer::new(options).expect("server");
    let bound = server.bind().expect("bind two IPv4 listeners");
    assert_eq!(bound.addrs().len(), 2);
    let addr0 = bound.addrs()[0];
    let addr1 = bound.addrs()[1];
    assert_ne!(addr0.port(), addr1.port());

    let mut hold = TcpStream::connect_timeout(&addr0, Duration::from_secs(2)).expect("connect");
    hold.set_write_timeout(Some(Duration::from_secs(2))).ok();
    hold.write_all(b"L").expect("partial header");
    std::thread::sleep(Duration::from_millis(200));

    let cfg = SigClientConfig {
        host: "127.0.0.1".into(),
        port: addr1.port(),
        timeout_ms: 3000,
        team: Some(PUBLIC_TEAM.into()),
        user: Some(ANONYMOUS_USER.into()),
        ..SigClientConfig::default()
    };
    let started = Instant::now();
    let pong = ping(&cfg).expect("second listener served after permit released");
    let elapsed = started.elapsed();
    assert_eq!(pong[0].name, "pong");
    assert!(
        elapsed >= Duration::from_millis(250),
        "second listener bypassed global worker cap: {elapsed:?}"
    );
    drop(hold);
    drop(bound);
    let _ = std::fs::remove_dir_all(&db);
}

#[test]
fn server_pem_files_are_capped_before_full_allocation() {
    let db = temp_db("pemcap-db");
    let files = temp_db("pemcap-files");
    std::fs::create_dir_all(&files).expect("mkdir");
    let cert = files.join("cert.pem");
    let key = files.join("key.pem");
    std::fs::write(&cert, vec![b'x'; MAX_PEM_BYTES + 1]).expect("oversized cert");
    std::fs::write(&key, b"x").expect("tiny key");
    let err = SigServer::new(ServerOptions {
        db_dir: db.clone(),
        cert: Some(cert.clone()),
        key: Some(key.clone()),
        ..ServerOptions::default()
    })
    .err()
    .expect("oversized cert must be rejected");
    assert!(
        err.contains("--sigserver-cert") && err.contains("exceeds"),
        "{err}"
    );

    std::fs::write(&cert, b"x").expect("tiny cert");
    std::fs::write(&key, vec![b'y'; MAX_PEM_BYTES + 1]).expect("oversized key");
    let err = SigServer::new(ServerOptions {
        db_dir: db.clone(),
        cert: Some(cert),
        key: Some(key),
        ..ServerOptions::default()
    })
    .err()
    .expect("oversized key must be rejected");
    assert!(
        err.contains("--sigserver-key") && err.contains("exceeds"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&db);
    let _ = std::fs::remove_dir_all(&files);
}

#[test]
fn sigserver_add_cli_arity_and_personal_scope() {
    let db = temp_db("cliadd");
    let db_s = db.to_str().expect("utf8 db path");
    for args in [
        vec!["--sigserver-add"],
        vec!["--sigserver-add", "key"],
        vec!["--sigserver-add", "k", "n", "s", "extra"],
    ] {
        let out = run_cli(&args);
        assert_eq!(out.status.code(), Some(2), "args {args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("--sigserver-add needs KEY NAME [SIG]"),
            "{err}"
        );
    }

    let out = run_cli(&[
        "--sigserver-add",
        "0x55aabb",
        "two_arg_fn",
        "--sigserver-db",
        db_s,
        "--sigserver-team",
        "teamT",
        "--sigserver-user",
        "alice",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let store = SignatureStore::open(&db).expect("open cli db");
    let digest = sigclient::function_hash(&[0x55, 0xaa, 0xbb]);
    let matches = store.lookup("teamT", "bob", &digest);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].name, "two_arg_fn");
    assert!(matches[0].signature.is_empty());

    let out = run_cli(&[
        "--sigserver-add",
        "raw-key",
        "three_arg_fn",
        "int f(void)",
        "--sigserver-db",
        db_s,
        "--sigserver-team",
        "teamT",
        "--sigserver-user",
        "alice",
        "--sigserver-personal",
        "--sigserver-metadata",
        "meta=1",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let store = SignatureStore::open(&db).expect("reopen cli db");
    let digest = sigclient::function_hash(b"raw-key");
    let matches = store.lookup("teamT", "alice", &digest);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].name, "three_arg_fn");
    assert_eq!(matches[0].signature, "int f(void)");
    assert!(
        store.lookup("teamT", "bob", &digest).is_empty(),
        "personal entry must not appear in the shared team DB"
    );
    let personal = std::fs::read_to_string(db.join("users").join("teamT").join("alice.jsonl"))
        .expect("personal file");
    assert!(personal.contains("\"m\":\"meta=1\""), "{personal}");

    let out = run_cli(&[
        "--sigserver-add",
        "k",
        "n",
        "--sigserver-db",
        db_s,
        "--sigserver-personal",
    ]);
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("personal override needs a named user"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&db);
}
