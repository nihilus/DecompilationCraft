//! SigServer: multi-user / multi-team signature server over TCP or TLS.
//!
//! Provenance: this uses a Lumina-style framed lookup protocol; no
//! Hex-Rays or Ghidra server wire format is reimplemented here.
//!
//! # Wire protocol (backward compatible)
//!
//! The frame is exactly the [`sigclient`] `LUM1`/`LUMR` frame:
//!
//! ```text
//! magic "LUM1"/"LUMR" | payload length u32le | payload
//! ```
//!
//! * **Legacy lookup** (payload length [`DIGEST_BYTES`]): the original
//!   32-byte SHA-256 digest. Served as team [`PUBLIC_TEAM`], user
//!   [`ANONYMOUS_USER`], no token; refused with `AUTH` when a shared or
//!   public team token is configured. Response uses status 0 (`no
//!   match`, count 0) or 1 (`matches`, followed by `name`/`prototype`
//!   records). Every existing [`sigclient::lookup`] call with no
//!   identity fields sends this exact frame, so the original client and
//!   this server interoperate unchanged.
//! * **Extended request** (`LX1`, payload = 32-byte digest +
//!   `b"LX1\0"` + `op: u8` + `team: u16len+utf8` + `user: u16len+utf8`
//!   + `token: u16len+utf8` + op-specific tail). [`sigclient`] exposes
//!   [`encode_extended_request`] and [`parse_extended_request`].
//!   Operations: [`OP_LOOKUP`], [`OP_REGISTER`] (shared team write),
//!   [`OP_REGISTER_PERSONAL`] (personal override), [`OP_LIST`],
//!   [`OP_PING`]. Register tail: `name`, `signature`, `metadata`
//!   (each `u16len+utf8`).
//! * **Responses** stay `LUMR` with the same `status`, `count` and
//!   record layout. Status 2 ([`STATUS_ERROR`]) carries one record
//!   whose `name` is a machine-readable error code (`AUTH`,
//!   `BAD_REQUEST`, `NAMESPACE`, `FULL`, `IO`) and `signature` is the
//!   detail. Legacy [`sigclient::parse_response_payload`] rejects status
//!   2; extended callers use [`sigclient::parse_status_payload`].
//!
//! # Shared stores and precedence
//!
//! Files under `--sigserver-db DIR`:
//!
//! ```text
//! DIR/public.jsonl                global public DB (team "public", shared)
//! DIR/teams/<team>.jsonl          ONE shared DB per team (all members write here)
//! DIR/users/<team>/<user>.jsonl   personal overrides for one user
//! DIR/tokens.jsonl                optional {"t":"team","k":"token"} team tokens
//! ```
//!
//! A line is `{"d":"<64 hex digest>","n":"<name>","s":"<prototype>",
//! "m":"<metadata>"}` with JSON-style escaping; `\n` and `\r` are
//! rejected in fields. Registration with [`Scope::Team`] (the default)
//! appends to the team's single shared file, so user A's upload is
//! immediately visible to user B in the same team; [`Scope::User`]
//! writes a personal override. Team and user names are restricted to
//! ASCII `[A-Za-z0-9_.-]`, 1..=64 bytes, with no `.`/`..` path
//! components, so no name can escape the DB directory.
//!
//! Lookup precedence for a digest is strictly:
//! **personal user DB > shared team DB > global `public` DB**.
//! The first namespace containing any entry for that digest wins;
//! lower-precedence matches for that digest are suppressed (a
//! personal override replaces, rather than merely precedes, the team
//! answer). All listeners and connections share one `Arc<SignatureStore>`
//! guarded by an `RwLock`, with a single-`write_all` O_APPEND plus an
//! advisory lockfile for cross-process safety, and one global worker
//! cap across all listeners.
//!
//! # Address binding
//!
//! `--sigserver-bind` accepts anything [`ToSocketAddrs`] accepts
//! (`127.0.0.1:PORT`, `[::1]:PORT`, `0.0.0.0:PORT`, `::`,
//! `localhost:PORT`), or a comma-separated list of two or more
//! bind addresses sharing the same store. On `::`, Linux normally
//! gives a dual-stack socket accepting both IPv4 and IPv6 clients;
//! the bind checks IPv4 reachability and reports a clear error when
//! the OS instead created an IPv6-only socket. Two listeners
//! (`127.0.0.1:PORT,[::1]:PORT`, or any two ports) always share one
//! store, so a write over IPv4 is visible over IPv6 immediately.
//!
//! # Authentication (documented subset)
//!
//! Without `--sigserver-token` and without `tokens.jsonl`, requests are
//! unauthenticated (local/lab default, preserving backward
//! compatibility). With `--sigserver-token TOKEN`, every request must
//! carry that token in the `LX1` token field (legacy requests are
//! refused with `AUTH`); comparison is constant-time (`subtle`) over
//! SHA-256 digests and tokens are never logged. `tokens.jsonl` entries
//! grant a team-specific token: requests for that team must present the
//! team token or the shared token, and legacy 32-byte requests are
//! refused with `AUTH` when a `public` team token is configured because
//! they cannot carry a token. This is a shared secret, not per-user
//! password hashing or a Ghidra/IDA-compatible auth protocol.
//!
//! # TLS mode
//!
//! `--sigserver-cert CERT.pem --sigserver-key KEY.pem` (both required
//! together) enables rustls TLS with the `ring` provider: a PEM
//! certificate chain and PKCS#8 private key are loaded once at
//! startup, and every accepted socket completes a TLS handshake
//! before any framed request is read. Plaintext on a TLS listener is
//! never accepted; TLS on a plaintext listener is never downgraded.
//! TLS 1.2 and 1.3 are offered; client authentication is disabled
//! (no mTLS).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use subtle::ConstantTimeEq;

use super::sigclient::{
    self, ANONYMOUS_USER, DIGEST_BYTES, EXT_FIELD_CAP, EXT_MAGIC, MAX_FRAME_BYTES, MAX_MATCHES,
    MAX_NAME_BYTES, MAX_PROTOTYPE_BYTES, OP_LIST, OP_LOOKUP, OP_PING, OP_REGISTER,
    OP_REGISTER_PERSONAL, PUBLIC_TEAM, REQUEST_MAGIC, RESPONSE_MAGIC, STATUS_ERROR, STATUS_MATCH,
    STATUS_NO_MATCH, SigClientConfig, SigMatch, SigNamespace,
};

/// Default port for `--sigserver-serve`.
pub const DEFAULT_BIND: &str = "127.0.0.1:8765";
/// Default DB directory for `--sigserver-db`.
pub const DEFAULT_DB_DIR: &str = "sigserver-db";
/// Default per-connection read/write timeout (ms).
pub const DEFAULT_TIMEOUT_MS: u64 = 5000;
/// Upper bound on simultaneously active connection worker threads.
pub const MAX_WORKERS: usize = 16;
/// Maximum bytes in one namespace `.jsonl` file.
pub const MAX_NAMESPACE_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum entries (lines) in one namespace.
pub const MAX_ENTRIES_PER_NAMESPACE: usize = 50_000;
/// Maximum bytes of the optional `metadata` field.
pub const MAX_METADATA_BYTES: usize = 1024;
/// Maximum length of a team or user name in bytes.
pub const MAX_NAMESPACE_CHARS: usize = 64;
const LOCK_TIMEOUT_MS: u64 = 2000;
const LOCK_STALE_MS: u64 = 10_000;
const POLL_INTERVAL_MS: u64 = 10;
const TOTAL_TIMEOUT_FACTOR: u64 = 4;

/// Where a registration is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Shared team DB (or global `public.jsonl` for team `public`).
    Team,
    /// Personal override DB for `(team, user)`.
    User,
}

/// One stored signature, including optional metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureRecord {
    pub digest: [u8; DIGEST_BYTES],
    pub name: String,
    pub signature: String,
    pub metadata: String,
}

/// Namespace key: `user == ""` denotes the shared team/public DB.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NamespaceKey {
    pub team: String,
    pub user: String,
}

/// Validate a team or user name against path traversal and unsafe
/// characters. Empty or `.`/`..` names are rejected.
pub fn validate_namespace_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAMESPACE_CHARS {
        return Err(format!(
            "sigserver: namespace name length {} outside 1..={MAX_NAMESPACE_CHARS}",
            name.len()
        ));
    }
    if name == "." || name == ".." {
        return Err(format!("sigserver: invalid namespace name {name:?}"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(format!(
            "sigserver: namespace name {name:?} has unsafe characters"
        ));
    }
    Ok(())
}

fn validate_text(field: &str, value: &str, cap: usize) -> Result<(), String> {
    if value.len() > cap {
        return Err(format!(
            "sigserver: {field} length {} exceeds cap {cap}",
            value.len()
        ));
    }
    if value.contains(['\n', '\r', '\0']) {
        return Err(format!("sigserver: {field} contains a control character"));
    }
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Minimal JSON string reader (no crate dependency): reads a quoted
/// string starting at `s[pos..]` with `\"`, `\\`, `\n`, `\r`, `\t`,
/// `\uXXXX` escapes and returns the decoded value and new position.
fn json_read_string(s: &str, pos: &mut usize) -> Result<String, String> {
    let bytes = s.as_bytes();
    if bytes.get(*pos) != Some(&b'"') {
        return Err("sigserver db: expected '\"'".to_string());
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        match b {
            b'"' => return Ok(out),
            b'\\' => {
                let esc = *bytes.get(*pos).ok_or("sigserver db: truncated escape")?;
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if bytes.len() - *pos < 4 {
                            return Err("sigserver db: truncated \\u escape".to_string());
                        }
                        let hex: String =
                            bytes[*pos..*pos + 4].iter().map(|b| *b as char).collect();
                        let code = u32::from_str_radix(&hex, 16)
                            .map_err(|_| "sigserver db: bad \\u escape".to_string())?;
                        let ch = char::from_u32(code).ok_or("sigserver db: bad unicode escape")?;
                        out.push(ch);
                        *pos += 4;
                    }
                    other => {
                        return Err(format!("sigserver db: unknown escape \\{}", other as char));
                    }
                }
            }
            _ => {
                let start = *pos - 1;
                while *pos < bytes.len() && bytes[*pos] != b'"' && bytes[*pos] != b'\\' {
                    *pos += 1;
                }
                out.push_str(&s[start..*pos]);
            }
        }
    }
    Err("sigserver db: unterminated string".to_string())
}

fn json_read_field(line: &str, key: &str) -> Result<String, String> {
    let needle = format!("\"{key}\":");
    let pos = line
        .find(&needle)
        .ok_or_else(|| format!("sigserver db: missing {key} field"))?
        + needle.len();
    json_read_string(line, &mut { pos })
}

fn encode_record(rec: &SignatureRecord) -> String {
    format!(
        "{{\"d\":\"{}\",\"n\":\"{}\",\"s\":\"{}\",\"m\":\"{}\"}}",
        rec.digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        json_escape(&rec.name),
        json_escape(&rec.signature),
        json_escape(&rec.metadata),
    )
}

fn decode_record(line: &str) -> Result<SignatureRecord, String> {
    let hex = json_read_field(line, "d")?;
    if hex.len() != DIGEST_BYTES * 2 {
        return Err("sigserver db: bad digest length".to_string());
    }
    let mut digest = [0u8; DIGEST_BYTES];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "sigserver db: bad digest hex".to_string())?;
    }
    let name = json_read_field(line, "n")?;
    let signature = json_read_field(line, "s")?;
    let metadata = json_read_field(line, "m")?;
    validate_text("name", &name, MAX_NAME_BYTES)?;
    validate_text("prototype", &signature, MAX_PROTOTYPE_BYTES)?;
    validate_text("metadata", &metadata, MAX_METADATA_BYTES)?;
    if name.is_empty() {
        return Err("sigserver db: empty name".to_string());
    }
    Ok(SignatureRecord {
        digest,
        name,
        signature,
        metadata,
    })
}

/// Namespace path under `dir`, after validation.
fn namespace_path(dir: &Path, key: &NamespaceKey) -> Result<PathBuf, String> {
    validate_namespace_name(&key.team)?;
    if key.user.is_empty() {
        if key.team == PUBLIC_TEAM {
            return Ok(dir.join("public.jsonl"));
        }
        return Ok(dir.join("teams").join(format!("{}.jsonl", key.team)));
    }
    validate_namespace_name(&key.user)?;
    Ok(dir
        .join("users")
        .join(&key.team)
        .join(format!("{}.jsonl", key.user)))
}

/// Advisory cross-process lock using `create_new` (std has no
/// `flock`). Held for one append; a lock older than `LOCK_STALE_MS`
/// is treated as stale. Best-effort, not a kernel mandatory lock.
struct AppendGuard {
    path: PathBuf,
}

impl AppendGuard {
    fn acquire(target: &Path) -> io::Result<Self> {
        let path = target.with_extension("jsonl.lock");
        let deadline = Instant::now() + Duration::from_millis(LOCK_TIMEOUT_MS);
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::metadata(&path)
                        && let Some(age) = meta.modified().ok().and_then(|t| t.elapsed().ok())
                        && age > Duration::from_millis(LOCK_STALE_MS)
                    {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("sigserver db lock timed out: {}", path.display()),
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for AppendGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Thread-safe in-memory index of all namespaces, mirrored to
/// per-namespace `.jsonl` files under `dir`.
pub struct SignatureStore {
    dir: PathBuf,
    entries: RwLock<HashMap<NamespaceKey, BTreeMap<[u8; DIGEST_BYTES], Vec<SignatureRecord>>>>,
    append_lock: Mutex<()>,
}

impl SignatureStore {
    /// Open (or create) the DB directory and load existing files.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(dir.join("teams"))
            .map_err(|e| format!("sigserver db {}: {e}", dir.display()))?;
        fs::create_dir_all(dir.join("users"))
            .map_err(|e| format!("sigserver db {}: {e}", dir.display()))?;
        let store = Self {
            dir,
            entries: RwLock::new(HashMap::new()),
            append_lock: Mutex::new(()),
        };
        store.load_all()?;
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn load_all(&self) -> Result<(), String> {
        let mut paths = Vec::new();
        let public = self.dir.join("public.jsonl");
        if public.exists() {
            paths.push(public);
        }
        for sub in ["teams", "users"] {
            let mut stack = vec![self.dir.join(sub)];
            while let Some(dir) = stack.pop() {
                let Ok(rd) = fs::read_dir(&dir) else { continue };
                for entry in rd.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if path.extension().is_some_and(|e| e == "jsonl") {
                        paths.push(path);
                    }
                }
            }
        }
        paths.sort();
        let mut loaded: HashMap<NamespaceKey, BTreeMap<[u8; DIGEST_BYTES], Vec<SignatureRecord>>> =
            HashMap::new();
        for path in paths {
            let key = self.key_for_path(&path)?;
            let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.len() > MAX_NAMESPACE_BYTES {
                return Err(format!(
                    "sigserver db {} exceeds {MAX_NAMESPACE_BYTES} byte cap",
                    path.display()
                ));
            }
            let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let rec = decode_record(line).map_err(|e| format!("{}: {e}", path.display()))?;
                let bucket = loaded.entry(key.clone()).or_default();
                if bucket
                    .get(&rec.digest)
                    .is_some_and(|list| list.contains(&rec) || list.len() >= MAX_MATCHES)
                {
                    continue;
                }
                let total: usize = bucket.values().map(Vec::len).sum();
                if total >= MAX_ENTRIES_PER_NAMESPACE {
                    return Err(format!(
                        "sigserver db {} exceeds {MAX_ENTRIES_PER_NAMESPACE} entries",
                        path.display()
                    ));
                }
                bucket.entry(rec.digest).or_default().push(rec);
            }
        }
        *self.entries.write().expect("store lock") = loaded;
        Ok(())
    }

    fn key_for_path(&self, path: &Path) -> Result<NamespaceKey, String> {
        let rel = path
            .strip_prefix(&self.dir)
            .map_err(|_| "sigserver db: path outside root".to_string())?;
        let comps: Vec<&str> = rel
            .components()
            .map(|c| c.as_os_str().to_str().unwrap_or(""))
            .collect();
        match comps.as_slice() {
            ["public.jsonl"] => Ok(NamespaceKey {
                team: PUBLIC_TEAM.to_string(),
                user: String::new(),
            }),
            ["teams", file] => {
                let team = file
                    .strip_suffix(".jsonl")
                    .ok_or("sigserver db: bad team file")?;
                validate_namespace_name(team)?;
                Ok(NamespaceKey {
                    team: team.to_string(),
                    user: String::new(),
                })
            }
            ["users", team, file] => {
                validate_namespace_name(team)?;
                let user = file
                    .strip_suffix(".jsonl")
                    .ok_or("sigserver db: bad user file")?;
                validate_namespace_name(user)?;
                Ok(NamespaceKey {
                    team: team.to_string(),
                    user: user.to_string(),
                })
            }
            _ => Err(format!("sigserver db: unexpected path {}", path.display())),
        }
    }

    /// Effective namespace key for a scoped write.
    pub fn scope_key(team: &str, user: &str, scope: Scope) -> Result<NamespaceKey, String> {
        validate_namespace_name(team)?;
        if scope == Scope::Team {
            return Ok(NamespaceKey {
                team: team.to_string(),
                user: String::new(),
            });
        }
        if user.is_empty() || user == ANONYMOUS_USER {
            return Err("sigserver: personal override needs a named user".to_string());
        }
        validate_namespace_name(user)?;
        Ok(NamespaceKey {
            team: team.to_string(),
            user: user.to_string(),
        })
    }

    /// Total entry count in one namespace.
    pub fn namespace_len(&self, key: &NamespaceKey) -> usize {
        self.entries
            .read()
            .expect("store lock")
            .get(key)
            .map_or(0, |b| b.values().map(Vec::len).sum())
    }

    /// Sorted `(namespace, entry_count)` list for `OP_LIST`.
    pub fn list_namespaces(&self) -> Vec<(NamespaceKey, usize)> {
        let entries = self.entries.read().expect("store lock");
        let mut out: Vec<(NamespaceKey, usize)> = entries
            .iter()
            .map(|(k, b)| (k.clone(), b.values().map(Vec::len).sum()))
            .collect();
        out.sort();
        out
    }

    /// Lookup with precedence **personal user > shared team > public**.
    /// The first namespace with any entry for `digest` wins and
    /// lower-precedence matches are suppressed.
    pub fn lookup(&self, team: &str, user: &str, digest: &[u8; DIGEST_BYTES]) -> Vec<SigMatch> {
        let entries = self.entries.read().expect("store lock");
        let mut keys = Vec::new();
        if !user.is_empty() && user != ANONYMOUS_USER {
            keys.push(NamespaceKey {
                team: team.to_string(),
                user: user.to_string(),
            });
        }
        keys.push(NamespaceKey {
            team: team.to_string(),
            user: String::new(),
        });
        if team != PUBLIC_TEAM {
            keys.push(NamespaceKey {
                team: PUBLIC_TEAM.to_string(),
                user: String::new(),
            });
        }
        for key in keys {
            let Some(records) = entries.get(&key).and_then(|b| b.get(digest)) else {
                continue;
            };
            let mut matches = Vec::new();
            for rec in records {
                let m = SigMatch {
                    name: rec.name.clone(),
                    signature: rec.signature.clone(),
                };
                if !matches.contains(&m) {
                    matches.push(m);
                    if matches.len() >= MAX_MATCHES {
                        break;
                    }
                }
            }
            if !matches.is_empty() {
                return matches;
            }
        }
        Vec::new()
    }

    /// Insert `record` into `scope`, deduplicating identical records
    /// and persisting one atomic append to the namespace file.
    pub fn register(
        &self,
        team: &str,
        user: &str,
        scope: Scope,
        record: SignatureRecord,
    ) -> Result<(), String> {
        let key = Self::scope_key(team, user, scope)?;
        validate_text("name", &record.name, MAX_NAME_BYTES)?;
        validate_text("prototype", &record.signature, MAX_PROTOTYPE_BYTES)?;
        validate_text("metadata", &record.metadata, MAX_METADATA_BYTES)?;
        if record.name.is_empty() {
            return Err("sigserver: empty name".to_string());
        }
        let path = namespace_path(&self.dir, &key)?;
        let line = encode_record(&record);

        let _guard = self.append_lock.lock().expect("append lock");
        {
            let mut entries = self.entries.write().expect("store lock");
            let bucket = entries.entry(key.clone()).or_default();
            let total: usize = bucket.values().map(Vec::len).sum();
            let list = bucket.entry(record.digest).or_default();
            if list.contains(&record) {
                return Ok(());
            }
            if total >= MAX_ENTRIES_PER_NAMESPACE {
                return Err(format!(
                    "sigserver: namespace {} full ({MAX_ENTRIES_PER_NAMESPACE} entries)",
                    key.team
                ));
            }
            if list.len() >= MAX_MATCHES {
                return Err(format!(
                    "sigserver: digest match list {} full ({MAX_MATCHES} matches)",
                    key.team
                ));
            }
            list.push(record.clone());
        }

        if let Err(e) = self.append_line(&path, &line) {
            let mut entries = self.entries.write().expect("store lock");
            if let Some(bucket) = entries.get_mut(&key)
                && let Some(list) = bucket.get_mut(&record.digest)
                && let Some(pos) = list.iter().position(|r| r == &record)
            {
                list.remove(pos);
                if list.is_empty() {
                    bucket.remove(&record.digest);
                }
            }
            return Err(format!("sigserver db append {}: {e}", path.display()));
        }
        Ok(())
    }

    fn append_line(&self, path: &Path, line: &str) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let _lock = AppendGuard::acquire(path)?;
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        let mut record_line = String::with_capacity(line.len() + 1);
        record_line.push_str(line);
        record_line.push('\n');
        if file.metadata()?.len() + record_line.len() as u64 > MAX_NAMESPACE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("namespace file exceeds {MAX_NAMESPACE_BYTES} byte cap"),
            ));
        }
        file.write_all(record_line.as_bytes())?;
        file.flush()
    }

    /// Reload all namespaces from disk (useful when an external tool
    /// edits the `.jsonl` files while the server is running).
    pub fn reload(&self) -> Result<(), String> {
        self.load_all()
    }
}

/// Server configuration.
#[derive(Clone, Debug)]
pub struct ServerOptions {
    /// Bind address(es); comma-separated for multiple listeners.
    pub bind: String,
    /// Directory holding the namespace `.jsonl` files.
    pub db_dir: PathBuf,
    /// Optional shared token required for all requests.
    pub token: Option<String>,
    /// Per-read/per-write timeout (ms).
    pub timeout_ms: u64,
    /// Overall per-connection deadline (ms); 0 derives `timeout_ms * 4`.
    pub total_timeout_ms: u64,
    /// Maximum active connection worker threads across all listeners.
    pub max_workers: usize,
    /// PEM certificate chain (required together with `key` for TLS).
    pub cert: Option<PathBuf>,
    /// PKCS#8 PEM private key (required together with `cert` for TLS).
    pub key: Option<PathBuf>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_string(),
            db_dir: PathBuf::from(DEFAULT_DB_DIR),
            token: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            total_timeout_ms: 0,
            max_workers: MAX_WORKERS,
            cert: None,
            key: None,
        }
    }
}

fn effective_total_timeout(options: &ServerOptions) -> Duration {
    let ms = if options.total_timeout_ms == 0 {
        options
            .timeout_ms
            .max(1)
            .saturating_mul(TOTAL_TIMEOUT_FACTOR)
    } else {
        options.total_timeout_ms.max(1)
    };
    Duration::from_millis(ms)
}

/// A SigServer sharing one `SignatureStore` across all listeners.
pub struct SigServer {
    store: Arc<SignatureStore>,
    options: ServerOptions,
    team_tokens: HashMap<String, String>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
}

/// Bound listeners and their accept-loop handles.
pub struct BoundServer {
    addrs: Vec<SocketAddr>,
    dual_stack_ipv4: Option<bool>,
    shutdown: Arc<AtomicBool>,
    joins: Vec<JoinHandle<()>>,
}

impl BoundServer {
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// `Some(true)` when a `[::]` listener accepted an IPv4 client.
    pub fn dual_stack_ipv4(&self) -> Option<bool> {
        self.dual_stack_ipv4
    }

    /// Stop accept loops. Active connections finish within their
    /// configured total connection deadline.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

impl Drop for BoundServer {
    fn drop(&mut self) {
        self.shutdown();
        for join in self.joins.drain(..) {
            let _ = join.join();
        }
    }
}

fn load_team_tokens(dir: &Path) -> Result<HashMap<String, String>, String> {
    let path = dir.join("tokens.jsonl");
    let mut out = HashMap::new();
    if !path.exists() {
        return Ok(out);
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let team = json_read_field(line, "t")?;
        let token = json_read_field(line, "k")?;
        validate_namespace_name(&team)?;
        out.insert(team, token);
    }
    Ok(out)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = sigclient::sha256(a.as_bytes());
    let b = sigclient::sha256(b.as_bytes());
    bool::from(a[..].ct_eq(&b[..]))
}

/// Build a rustls server config from a PEM certificate chain and a
/// PKCS#8 PEM private key, using the `ring` provider.
pub fn server_tls_config(cert_pem: &str, key_pem: &str) -> Result<rustls::ServerConfig, String> {
    let mut certs = Vec::new();
    for der in sigclient::pem_blocks(cert_pem, "CERTIFICATE")? {
        certs.push(CertificateDer::from(der));
    }
    let keys = sigclient::pem_blocks(key_pem, "PRIVATE KEY")?;
    if keys.len() != 1 {
        return Err(format!(
            "sigserver TLS: expected one PKCS#8 PRIVATE KEY block, found {}",
            keys.len()
        ));
    }
    let key = PrivatePkcs8KeyDer::from(keys.into_iter().next().expect("one key"));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("sigserver TLS versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key.into())
        .map_err(|e| format!("sigserver TLS certificate/key: {e}"))
}

fn read_tls_material(options: &ServerOptions) -> Result<Option<Arc<rustls::ServerConfig>>, String> {
    match (&options.cert, &options.key) {
        (Some(cert), Some(key)) => {
            let cert_pem = sigclient::read_pem_file(cert, "--sigserver-cert")?;
            let key_pem = sigclient::read_pem_file(key, "--sigserver-key")?;
            let cfg = server_tls_config(
                std::str::from_utf8(&cert_pem).map_err(|e| format!("--sigserver-cert: {e}"))?,
                std::str::from_utf8(&key_pem).map_err(|e| format!("--sigserver-key: {e}"))?,
            )?;
            Ok(Some(Arc::new(cfg)))
        }
        (Some(_), None) => Err("--sigserver-cert requires --sigserver-key".to_string()),
        (None, Some(_)) => Err("--sigserver-key requires --sigserver-cert".to_string()),
        (None, None) => Ok(None),
    }
}

impl SigServer {
    pub fn new(options: ServerOptions) -> Result<Self, String> {
        let store = Arc::new(SignatureStore::open(&options.db_dir)?);
        let team_tokens = load_team_tokens(&options.db_dir)?;
        let tls_config = read_tls_material(&options)?;
        Ok(Self {
            store,
            options,
            team_tokens,
            tls_config,
        })
    }

    pub fn store(&self) -> Arc<SignatureStore> {
        Arc::clone(&self.store)
    }

    /// Bind every address in `options.bind` and start bounded accept
    /// loops. All listeners share the same `Arc<SignatureStore>`.
    pub fn bind(&self) -> Result<BoundServer, String> {
        let specs: Vec<&str> = self
            .options
            .bind
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if specs.is_empty() {
            return Err("sigserver: empty bind address".to_string());
        }
        let mut listeners: Vec<TcpListener> = Vec::new();
        let mut errors = Vec::new();
        for spec in &specs {
            let addrs: Vec<SocketAddr> = spec
                .to_socket_addrs()
                .map_err(|e| format!("sigserver resolve {spec}: {e}"))?
                .collect();
            if addrs.is_empty() {
                return Err(format!("sigserver resolve {spec}: no addresses"));
            }
            for addr in addrs {
                match TcpListener::bind(addr) {
                    Ok(l) => listeners.push(l),
                    Err(e) => errors.push(format!("{addr}: {e}")),
                }
            }
        }
        if listeners.is_empty() {
            return Err(format!("sigserver bind failed: {}", errors.join("; ")));
        }

        // On `::`, check whether the OS gave us a dual-stack socket.
        let mut dual_stack_ipv4 = None;
        let mut v6_unspecified_port = None;
        for listener in &listeners {
            let addr = listener.local_addr().map_err(|e| e.to_string())?;
            if addr.is_ipv6() && addr.ip().is_unspecified() {
                v6_unspecified_port = Some(addr.port());
            }
        }
        if let Some(port) = v6_unspecified_port {
            match self.probe_ipv4(port, &listeners) {
                Ok(true) => dual_stack_ipv4 = Some(true),
                Ok(false) => {
                    let has_v4_listener = listeners
                        .iter()
                        .any(|l| l.local_addr().is_ok_and(|a| a.is_ipv4()));
                    if has_v4_listener {
                        dual_stack_ipv4 = Some(false);
                        eprintln!(
                            "sigserver: [::]:{port} is IPv6-only on this OS; \
                             the separate IPv4 listener serves IPv4 clients"
                        );
                    } else {
                        return Err(format!(
                            "sigserver: [::]:{port} is IPv6-only on this OS \
                             (IPv4 clients cannot connect). Bind \
                             0.0.0.0:{port}, set net.ipv6.bindv6only=0, or \
                             use two listeners sharing one --sigserver-db"
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let mut addrs = Vec::new();
        for listener in &listeners {
            addrs.push(listener.local_addr().map_err(|e| e.to_string())?);
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        let workers = Arc::new((Mutex::new(0usize), Condvar::new()));
        let mut joins = Vec::new();
        for listener in listeners {
            let store = Arc::clone(&self.store);
            let options = self.options.clone();
            let team_tokens = self.team_tokens.clone();
            let tls_config = self.tls_config.clone();
            let stop = Arc::clone(&shutdown);
            let workers = Arc::clone(&workers);
            joins.push(thread::spawn(move || {
                accept_loop(
                    listener,
                    store,
                    options,
                    team_tokens,
                    tls_config,
                    stop,
                    workers,
                );
            }));
        }
        Ok(BoundServer {
            addrs,
            dual_stack_ipv4,
            shutdown,
            joins,
        })
    }

    /// Check if a `[::]` listener also reaches `127.0.0.1:port`.
    /// The probe connection is accepted and drained by this function
    /// before any worker threads start.
    fn probe_ipv4(&self, port: u16, listeners: &[TcpListener]) -> Result<bool, String> {
        let v6 = listeners
            .iter()
            .find(|l| {
                l.local_addr()
                    .is_ok_and(|a| a.is_ipv6() && a.ip().is_unspecified() && a.port() == port)
            })
            .expect("v6 listener");
        let probe = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(200),
        );
        if probe.is_err() {
            return Ok(false);
        }
        let probe = probe.expect("connected");
        probe
            .set_read_timeout(Some(Duration::from_millis(200)))
            .ok();
        if let Ok((mut accepted, _)) = v6.accept() {
            accepted
                .set_read_timeout(Some(Duration::from_millis(200)))
                .ok();
            let mut buf = [0u8; 8];
            let _ = accepted.read_exact(&mut buf);
        }
        Ok(true)
    }

    fn serve_connection(
        &self,
        mut stream: TcpStream,
        store: &SignatureStore,
        timeout: Duration,
        total_timeout: Duration,
        tls_config: Option<Arc<rustls::ServerConfig>>,
    ) {
        stream.set_read_timeout(Some(timeout)).ok();
        stream.set_write_timeout(Some(timeout)).ok();
        stream.set_nodelay(true).ok();
        let deadline = Instant::now() + total_timeout;
        let _deadline = DeadlineGuard::start(&stream, deadline);
        if let Some(cfg) = tls_config {
            let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                return;
            };
            let mut tls = sigclient::TlsStream::new(stream, conn);
            if tls.complete_io().is_err() {
                return;
            }
            self.serve_io(&mut tls, store);
        } else {
            self.serve_io(&mut stream, store);
        }
    }

    fn serve_io(&self, io: &mut (impl Read + Write), store: &SignatureStore) {
        let mut header = [0u8; 8];
        if io.read_exact(&mut header).is_err() {
            return;
        }
        if header[..4] != REQUEST_MAGIC {
            return;
        }
        let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if len > MAX_FRAME_BYTES {
            return;
        }
        let mut payload = vec![0u8; len];
        if io.read_exact(&mut payload).is_err() {
            return;
        }
        let mut frame = Vec::with_capacity(8 + len);
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&payload);
        let (parsed, _) = match sigclient::decode_frame(&frame, &REQUEST_MAGIC) {
            Ok(v) => v,
            Err(_) => return,
        };
        let response = self.handle_payload(store, parsed);
        if let Ok(frame) = sigclient::encode_frame(&RESPONSE_MAGIC, &response) {
            let _ = io.write_all(&frame);
        }
    }

    /// Build a `LUMR` response payload for one request payload.
    fn handle_payload(&self, store: &SignatureStore, payload: &[u8]) -> Vec<u8> {
        let response = self.dispatch(store, payload);
        match response {
            Ok((status, matches)) => sigclient::encode_status_payload(status, &matches)
                .unwrap_or_else(|e| error_payload("IO", &e)),
            Err((code, msg)) => error_payload(code, &msg),
        }
    }

    fn dispatch(
        &self,
        store: &SignatureStore,
        payload: &[u8],
    ) -> Result<(u8, Vec<SigMatch>), (&'static str, String)> {
        if payload.len() == DIGEST_BYTES {
            if self.options.token.is_some() || self.team_tokens.contains_key(PUBLIC_TEAM) {
                return Err(("AUTH", "token required for legacy lookup".to_string()));
            }
            let mut digest = [0u8; DIGEST_BYTES];
            digest.copy_from_slice(payload);
            let matches = store.lookup(PUBLIC_TEAM, ANONYMOUS_USER, &digest);
            let status = if matches.is_empty() {
                STATUS_NO_MATCH
            } else {
                STATUS_MATCH
            };
            return Ok((status, matches));
        }
        let req = sigclient::parse_extended_request(payload).map_err(|e| ("BAD_REQUEST", e))?;
        let team = req.namespace.team;
        let user = req.namespace.user;
        validate_namespace_name(team).map_err(|e| ("NAMESPACE", e))?;
        validate_namespace_name(user).map_err(|e| ("NAMESPACE", e))?;
        self.authorize(team, req.namespace.token)?;

        match req.op {
            OP_LOOKUP => {
                if !req.extra.is_empty() {
                    return Err(("BAD_REQUEST", "lookup has trailing bytes".to_string()));
                }
                let matches = store.lookup(team, user, &req.digest);
                let status = if matches.is_empty() {
                    STATUS_NO_MATCH
                } else {
                    STATUS_MATCH
                };
                Ok((status, matches))
            }
            OP_REGISTER | OP_REGISTER_PERSONAL => {
                let scope = if req.op == OP_REGISTER_PERSONAL {
                    Scope::User
                } else {
                    Scope::Team
                };
                let mut pos = 0usize;
                let name = read_ext_field(req.extra, &mut pos, MAX_NAME_BYTES, "name")?;
                let signature =
                    read_ext_field(req.extra, &mut pos, MAX_PROTOTYPE_BYTES, "prototype")?;
                let metadata = read_ext_field(req.extra, &mut pos, MAX_METADATA_BYTES, "metadata")?;
                if pos != req.extra.len() {
                    return Err(("BAD_REQUEST", "trailing bytes in register".to_string()));
                }
                store
                    .register(
                        team,
                        user,
                        scope,
                        SignatureRecord {
                            digest: req.digest,
                            name: name.to_string(),
                            signature: signature.to_string(),
                            metadata: metadata.to_string(),
                        },
                    )
                    .map_err(|e| {
                        if e.contains("full") {
                            ("FULL", e)
                        } else if e.contains("namespace") || e.contains("user") {
                            ("NAMESPACE", e)
                        } else {
                            ("BAD_REQUEST", e)
                        }
                    })?;
                Ok((
                    STATUS_MATCH,
                    vec![SigMatch {
                        name: "registered".to_string(),
                        signature: format!("{scope:?} {team}"),
                    }],
                ))
            }
            OP_LIST => {
                if !req.extra.is_empty() {
                    return Err(("BAD_REQUEST", "list has trailing bytes".to_string()));
                }
                let entries = store.list_namespaces();
                if entries.is_empty() {
                    return Ok((STATUS_NO_MATCH, Vec::new()));
                }
                let matches = entries
                    .into_iter()
                    .map(|(k, count)| SigMatch {
                        name: if k.user.is_empty() {
                            format!("team:{}", k.team)
                        } else {
                            format!("user:{}/{}", k.team, k.user)
                        },
                        signature: format!("entries={count}"),
                    })
                    .collect();
                Ok((STATUS_MATCH, matches))
            }
            OP_PING => {
                if !req.extra.is_empty() {
                    return Err(("BAD_REQUEST", "ping has trailing bytes".to_string()));
                }
                Ok((
                    STATUS_MATCH,
                    vec![SigMatch {
                        name: "pong".to_string(),
                        signature: "LUM1/LX1 v1".to_string(),
                    }],
                ))
            }
            other => Err(("BAD_REQUEST", format!("unknown op {other}"))),
        }
    }

    fn authorize(&self, team: &str, token: &str) -> Result<(), (&'static str, String)> {
        if self
            .options
            .token
            .as_deref()
            .is_some_and(|shared| constant_time_eq(token, shared))
        {
            return Ok(());
        }
        if self
            .team_tokens
            .get(team)
            .is_some_and(|team_token| constant_time_eq(token, team_token))
        {
            return Ok(());
        }
        if self.options.token.is_some() || self.team_tokens.contains_key(team) {
            return Err(("AUTH", format!("invalid token for team {team}")));
        }
        Ok(())
    }
}

fn read_ext_field<'a>(
    extra: &'a [u8],
    pos: &mut usize,
    cap: usize,
    what: &str,
) -> Result<&'a str, (&'static str, String)> {
    if extra.len() - *pos < 2 {
        return Err(("BAD_REQUEST", format!("truncated {what} length")));
    }
    let len = u16::from_le_bytes([extra[*pos], extra[*pos + 1]]) as usize;
    *pos += 2;
    if len > cap || len > EXT_FIELD_CAP {
        return Err(("BAD_REQUEST", format!("{what} length {len} exceeds cap")));
    }
    if extra.len() - *pos < len {
        return Err(("BAD_REQUEST", format!("truncated {what}")));
    }
    let text = std::str::from_utf8(&extra[*pos..*pos + len])
        .map_err(|_| ("BAD_REQUEST", format!("{what} is not UTF-8")))?;
    *pos += len;
    Ok(text)
}

fn error_payload(code: &str, msg: &str) -> Vec<u8> {
    sigclient::encode_status_payload(
        STATUS_ERROR,
        &[SigMatch {
            name: code.to_string(),
            signature: msg.to_string(),
        }],
    )
    .unwrap_or_else(|_| vec![STATUS_ERROR, 0, 0, 0, 0])
}

struct DeadlineGuard {
    state: Arc<(Mutex<bool>, Condvar)>,
    join: Option<JoinHandle<()>>,
}

impl DeadlineGuard {
    fn start(stream: &TcpStream, deadline: Instant) -> Self {
        let state = Arc::new((Mutex::new(false), Condvar::new()));
        let join = stream.try_clone().ok().map(|socket| {
            let state = Arc::clone(&state);
            thread::spawn(move || {
                let (lock, cv) = &*state;
                let mut finished = lock.lock().expect("deadline lock");
                loop {
                    if *finished {
                        return;
                    }
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        drop(finished);
                        let _ = socket.shutdown(std::net::Shutdown::Both);
                        return;
                    };
                    let (next, wait) = cv.wait_timeout(finished, remaining).expect("deadline lock");
                    finished = next;
                    if wait.timed_out() {
                        break;
                    }
                }
                drop(finished);
                let _ = socket.shutdown(std::net::Shutdown::Both);
            })
        });
        Self { state, join }
    }
}

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        let (lock, cv) = &*self.state;
        *lock.lock().expect("deadline lock") = true;
        cv.notify_all();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

struct WorkerPermit {
    state: Arc<(Mutex<usize>, Condvar)>,
}

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        let (lock, cv) = &*self.state;
        let mut active = lock.lock().expect("worker lock");
        *active -= 1;
        cv.notify_one();
    }
}

fn acquire_worker(state: &Arc<(Mutex<usize>, Condvar)>, max: usize) -> WorkerPermit {
    let (lock, cv) = &**state;
    let mut active = lock.lock().expect("worker lock");
    while *active >= max {
        active = cv.wait(active).expect("worker lock");
    }
    *active += 1;
    drop(active);
    WorkerPermit {
        state: Arc::clone(state),
    }
}

fn accept_loop(
    listener: TcpListener,
    store: Arc<SignatureStore>,
    options: ServerOptions,
    team_tokens: HashMap<String, String>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    stop: Arc<AtomicBool>,
    workers: Arc<(Mutex<usize>, Condvar)>,
) {
    listener.set_nonblocking(true).ok();
    let timeout = Duration::from_millis(options.timeout_ms.max(1));
    let total_timeout = effective_total_timeout(&options);
    let max_workers = options.max_workers.max(1);
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let permit = acquire_worker(&workers, max_workers);
                let store = Arc::clone(&store);
                let options = options.clone();
                let team_tokens = team_tokens.clone();
                let tls_config = tls_config.clone();
                thread::spawn(move || {
                    let _permit = permit;
                    let server = SigServer {
                        store,
                        options,
                        team_tokens,
                        tls_config: None,
                    };
                    server.serve_connection(
                        stream,
                        &server.store,
                        timeout,
                        total_timeout,
                        tls_config,
                    );
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
            }
            Err(_) if stop.load(Ordering::SeqCst) => break,
            Err(e) => {
                eprintln!("sigserver: accept: {e}");
                thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
            }
        }
    }
}

/// Send one `LX1` extended request and decode the `LUMR` response.
/// Returns `(status, records)`; status [`STATUS_ERROR`] is returned as
/// `Err("sigserver CODE: detail")` so callers never mistake it
/// for a match.
pub fn extended_call(
    config: &SigClientConfig,
    digest: &[u8],
    op: u8,
    namespace: SigNamespace<'_>,
    extra: &[u8],
) -> Result<(u8, Vec<SigMatch>), String> {
    let frame = sigclient::encode_extended_request(digest, op, namespace, extra)?;
    let timeout = Duration::from_millis(sigclient::effective_timeout_ms(config));
    let mut stream = sigclient::open_stream(config, timeout)?;
    stream
        .write_all(&frame)
        .map_err(|e| format!("sigserver write: {e}"))?;
    let mut header = [0u8; 8];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("sigserver read: {e}"))?;
    let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(format!(
            "sigserver: frame length {len} exceeds cap {MAX_FRAME_BYTES}"
        ));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("sigserver read: {e}"))?;
    let mut full = Vec::with_capacity(8 + len);
    full.extend_from_slice(&header);
    full.extend_from_slice(&payload);
    let (parsed, _) = sigclient::decode_frame(&full, &RESPONSE_MAGIC)?;
    let (status, matches) = sigclient::parse_status_payload(parsed)?;
    if status == STATUS_ERROR {
        let mut msg = "unknown error".to_string();
        if let Some(first) = matches.first() {
            msg = format!("{}: {}", first.name, first.signature);
        }
        return Err(format!("sigserver {msg}"));
    }
    Ok((status, matches))
}

/// Encode the `u16`-length register tail.
pub fn encode_register_extra(
    name: &str,
    signature: &str,
    metadata: &str,
) -> Result<Vec<u8>, String> {
    let mut extra = Vec::new();
    for (field, cap) in [
        ("name", MAX_NAME_BYTES),
        ("prototype", MAX_PROTOTYPE_BYTES),
        ("metadata", MAX_METADATA_BYTES),
    ] {
        let value = match field {
            "name" => name,
            "prototype" => signature,
            _ => metadata,
        };
        if value.len() > cap || value.len() > EXT_FIELD_CAP || value.contains(['\n', '\r', '\0']) {
            return Err(format!("sigserver: invalid {field}"));
        }
        extra.extend_from_slice(&(value.len() as u16).to_le_bytes());
        extra.extend_from_slice(value.as_bytes());
    }
    Ok(extra)
}

/// Register a signature over the wire using `config`'s namespace.
pub fn register(
    config: &SigClientConfig,
    scope: Scope,
    digest: &[u8],
    name: &str,
    signature: &str,
    metadata: &str,
) -> Result<Vec<SigMatch>, String> {
    let op = if scope == Scope::User {
        OP_REGISTER_PERSONAL
    } else {
        OP_REGISTER
    };
    let extra = encode_register_extra(name, signature, metadata)?;
    Ok(extended_call(
        config,
        digest,
        op,
        SigNamespace::from_config(config),
        &extra,
    )?
    .1)
}

/// Health/ping request with the config's namespace.
pub fn ping(config: &SigClientConfig) -> Result<Vec<SigMatch>, String> {
    Ok(extended_call(
        config,
        &[0u8; DIGEST_BYTES],
        OP_PING,
        SigNamespace::from_config(config),
        &[],
    )?
    .1)
}

/// List namespaces visible to the server (team and user entry counts).
pub fn list(config: &SigClientConfig) -> Result<Vec<SigMatch>, String> {
    Ok(extended_call(
        config,
        &[0u8; DIGEST_BYTES],
        OP_LIST,
        SigNamespace::from_config(config),
        &[],
    )?
    .1)
}

/// Convenience helper for `--sigserver-add`: hash `key` as text or
/// `0x`-prefixed hex bytes and register it into `store` directly.
pub fn register_from_key(
    store: &SignatureStore,
    key: &str,
    team: &str,
    user: &str,
    scope: Scope,
    name: &str,
    signature: &str,
    metadata: &str,
) -> Result<(), String> {
    let bytes: Vec<u8> =
        if let Some(hex) = key.strip_prefix("0x").or_else(|| key.strip_prefix("0X")) {
            if hex.len() % 2 != 0 {
                return Err(format!("--sigserver-add: odd-length hex key {key:?}"));
            }
            (0..hex.len())
                .step_by(2)
                .map(|i| {
                    u8::from_str_radix(&hex[i..i + 2], 16)
                        .map_err(|_| format!("--sigserver-add: bad hex key {key:?}"))
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            key.as_bytes().to_vec()
        };
    if bytes.is_empty() || bytes.len() > sigclient::MAX_HASH_INPUT_BYTES {
        return Err("--sigserver-add: empty or oversized key".to_string());
    }
    store.register(
        team,
        user,
        scope,
        SignatureRecord {
            digest: sigclient::function_hash(&bytes),
            name: name.to_string(),
            signature: signature.to_string(),
            metadata: metadata.to_string(),
        },
    )
}

/// Re-export the `LX1` marker for protocol documentation/tests.
pub const EXTENSION_MAGIC: [u8; 4] = EXT_MAGIC;
