//! SigClient: framed signature lookup client.
//!
//! Speaks a small framed TCP protocol to a SigServer-compatible metadata
//! server and answers "which library function do these bytes belong
//! to?" without bundling a signature database. This is the framing
//! documented below (lookup by a hash of the function bytes); it is
//! not a proprietary wire protocol.
//!
//! # Wire format
//!
//! Every message, both directions, is one length-prefixed frame:
//!
//! ```text
//! offset  size  field
//! 0       4     magic: "LUM1" (request) or "LUMR" (response)
//! 4       4     payload length, u32 little-endian (payload only)
//! 8       N     payload
//! ```
//!
//! * Request payload: the 32-byte SHA-256 digest of the function
//!   bytes (see [`function_hash`]). Raw bytes never leave the client.
//! * Response payload: `status: u8`, `count: u32le`, then `count`
//!   records of `name_len: u32le, name, proto_len: u32le, proto`
//!   (UTF-8 text; `proto` may be empty). `status` is 0 for "no
//!   match" (count 0) and 1 for "matches follow"; status 2
//!   ([`STATUS_ERROR`]) carries one record whose `name` is an error
//!   code and `signature` the detail, accepted only by
//!   [`parse_status_payload`]. Any other status, a truncated record
//!   or trailing bytes are a protocol error.
//!   Matches are returned as [`SigMatch`]: `name` is the symbol
//!   name and `signature` carries the prototype text when the server
//!   sends one (empty otherwise).
//!
//! Frame payloads, field lengths and match counts are capped
//! ([`MAX_FRAME_BYTES`], [`MAX_NAME_BYTES`], [`MAX_PROTOTYPE_BYTES`],
//! [`MAX_MATCHES`]) and checked before allocating or trusting them, so
//! a hostile or broken server cannot make the client allocate without
//! bound or wait forever: connect, read and write all use the
//! configured timeout (see [`effective_timeout_ms`]).
//!
//! A response frame that ends early (EOF mid-header or mid-payload)
//! is retried exactly once on a fresh connection. A clean EOF before
//! any response byte is not an error: it yields no matches, as the
//! original minimal client did. Protocol errors (bad magic, oversize
//! frame, malformed payload) and timeouts are not retried.
//!
//! # Hashing and normalisation
//!
//! The lookup key is [`function_hash`]: SHA-256 over the function
//! bytes as given. Bytes that differ between builds of the same
//! function (relocated addresses, patched call targets) make hashes
//! differ too, so callers that know which bytes are relocatable can
//! zero them first with [`normalize_function_bytes`] and hash with
//! [`normalized_function_hash`], or call [`lookup_normalized`]. The
//! existing caller passes raw instruction bytes with no relocation
//! map, so [`lookup`] applies no zeroing; that option exists for
//! callers that have one. Hash input is capped at
//! [`MAX_HASH_INPUT_BYTES`].
//!
//! # Environment gating
//!
//! [`lookup`] takes an explicit [`SigClientConfig`] and ignores the
//! environment. The env-based helpers are the opt-in path:
//!
//! * `DECOMPILATIONCRAFT_SIGCLIENT` ([`ENV_SIGCLIENT_VAR`], the existing
//!   gate the loader in `formats` already checks): `host` or
//!   `host:port` (port defaults to 80). Unset, empty or one of
//!   `0`, `off`, `no`, `none`, `false` (case-insensitive) disables
//!   the lookup: [`config_from_env`] returns `None` and
//!   [`lookup_from_env`] returns `None` immediately, with no network
//!   traffic.
//! * `DECOMPILATIONCRAFT_SIGCLIENT_TIMEOUT_MS`
//!   ([`ENV_SIGCLIENT_TIMEOUT_VAR`]): optional timeout override in
//!   milliseconds for [`config_from_env`], clamped by
//!   [`effective_timeout_ms`]; invalid values are ignored.
//! * `DECOMPILATIONCRAFT_SIGCLIENT_USER`, `DECOMPILATIONCRAFT_SIGCLIENT_TEAM`
//!   and `DECOMPILATIONCRAFT_SIGCLIENT_TOKEN` ([`ENV_SIGCLIENT_USER_VAR`],
//!   [`ENV_SIGCLIENT_TEAM_VAR`], [`ENV_SIGCLIENT_TOKEN_VAR`]): optional
//!   namespace identity for [`config_from_env`]. When none is set,
//!   the client sends the original 32-byte digest frame (default
//!   `public` team, anonymous user) and works with any server speaking
//!   the original framing. See [`sigserver`] for the `LX1`
//!   namespace extension.
//! * `DECOMPILATIONCRAFT_SIGCLIENT_TLS` ([`ENV_SIGCLIENT_TLS_VAR`]):
//!   `1`, `true`, `yes` or `on` enables verified TLS with rustls
//!   (`ring` provider). `DECOMPILATIONCRAFT_SIGCLIENT_CA` adds a PEM CA
//!   certificate and `DECOMPILATIONCRAFT_SIGCLIENT_SERVER_NAME` overrides
//!   the expected certificate name (default `host`). Certificate and
//!   hostname verification are always enforced; a TLS failure never
//!   falls back to plaintext.
//!
//! Status: client implementation for the framing above, plus the
//! optional `LX1` extension and verified rustls TLS; the in-tree tests
//! run it against a fake TCP server and against the in-tree SigServer.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};

/// Env gate: `host` or `host:port` of the SigServer.
pub const ENV_SIGCLIENT_VAR: &str = "DECOMPILATIONCRAFT_SIGCLIENT";
/// Optional timeout override (ms) honoured by [`config_from_env`].
pub const ENV_SIGCLIENT_TIMEOUT_VAR: &str = "DECOMPILATIONCRAFT_SIGCLIENT_TIMEOUT_MS";
/// Optional user name for the shared team / personal namespace.
pub const ENV_SIGCLIENT_USER_VAR: &str = "DECOMPILATIONCRAFT_SIGCLIENT_USER";
/// Optional team name for the shared team namespace.
pub const ENV_SIGCLIENT_TEAM_VAR: &str = "DECOMPILATIONCRAFT_SIGCLIENT_TEAM";
/// Optional shared token sent in the namespace extension.
pub const ENV_SIGCLIENT_TOKEN_VAR: &str = "DECOMPILATIONCRAFT_SIGCLIENT_TOKEN";
/// Enable TLS (`1`, `true`, `yes`, `on`). No silent downgrade to plaintext.
pub const ENV_SIGCLIENT_TLS_VAR: &str = "DECOMPILATIONCRAFT_SIGCLIENT_TLS";
/// PEM file with an additional trusted CA certificate.
pub const ENV_SIGCLIENT_CA_VAR: &str = "DECOMPILATIONCRAFT_SIGCLIENT_CA";
/// Expected server certificate name (defaults to `host`).
pub const ENV_SIGCLIENT_SERVER_NAME_VAR: &str = "DECOMPILATIONCRAFT_SIGCLIENT_SERVER_NAME";

/// Largest PEM file accepted for a custom CA.
pub const MAX_PEM_BYTES: usize = 1024 * 1024;
/// Buffer size for one bounded TLS record read (max record + overhead).
pub(crate) const MAX_TLS_RECORD_BYTES: usize = 16 * 1024 + 2048;
/// Cap on encrypted bytes processed per connection (handshake + framed I/O).
pub(crate) const MAX_TLS_IO_BYTES: usize = 256 * 1024;

pub const REQUEST_MAGIC: [u8; 4] = *b"LUM1";
pub const RESPONSE_MAGIC: [u8; 4] = *b"LUMR";
/// Marker after the 32-byte digest that introduces the `LX1`
/// namespace extension (see [`encode_extended_request`]).
pub const EXT_MAGIC: [u8; 4] = *b"LX1\0";
pub const OP_LOOKUP: u8 = 1;
pub const OP_REGISTER: u8 = 2;
pub const OP_LIST: u8 = 3;
pub const OP_PING: u8 = 4;
pub const OP_REGISTER_PERSONAL: u8 = 5;
pub const STATUS_NO_MATCH: u8 = 0;
pub const STATUS_MATCH: u8 = 1;
pub const STATUS_ERROR: u8 = 2;
/// Cap on each `u16`-length text field of an extended request.
pub const EXT_FIELD_CAP: usize = 4096;
pub const DIGEST_BYTES: usize = 32;
pub const DEFAULT_PORT: u16 = 80;
pub const DEFAULT_TIMEOUT_MS: u64 = 1500;
pub const MAX_TIMEOUT_MS: u64 = 30_000;
/// Largest frame payload accepted in either direction.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_NAME_BYTES: usize = 4096;
pub const MAX_PROTOTYPE_BYTES: usize = 8192;
pub const MAX_MATCHES: usize = 1024;
/// Largest function-bytes input hashed for a lookup.
pub const MAX_HASH_INPUT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigClientConfig {
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
    /// Optional user identity; sends the `LX1` extension when set.
    pub user: Option<String>,
    /// Optional team identity; sends the `LX1` extension when set.
    pub team: Option<String>,
    /// Optional shared token; sends the `LX1` extension when set.
    pub token: Option<String>,
    /// Require verified TLS; never fall back to plaintext.
    pub tls: bool,
    /// Optional PEM CA certificate trusted in addition to system roots.
    pub ca_cert: Option<PathBuf>,
    /// Expected server name in the certificate (defaults to `host`).
    pub server_name: Option<String>,
}

impl Default for SigClientConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: DEFAULT_PORT,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            user: None,
            team: None,
            token: None,
            tls: false,
            ca_cert: None,
            server_name: None,
        }
    }
}

/// Namespace fields carried by an `LX1` extended request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigNamespace<'a> {
    pub team: &'a str,
    pub user: &'a str,
    pub token: &'a str,
}

/// Default team for legacy 32-byte digest requests.
pub const PUBLIC_TEAM: &str = "public";
/// User name for legacy 32-byte digest requests.
pub const ANONYMOUS_USER: &str = "anonymous";

impl<'a> SigNamespace<'a> {
    pub fn from_config(config: &'a SigClientConfig) -> Self {
        Self {
            team: config.team.as_deref().unwrap_or(PUBLIC_TEAM),
            user: config.user.as_deref().unwrap_or(ANONYMOUS_USER),
            token: config.token.as_deref().unwrap_or(""),
        }
    }
}

/// A parsed `LX1` extended request, borrowing the frame payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedRequest<'a> {
    pub digest: [u8; DIGEST_BYTES],
    pub op: u8,
    pub namespace: SigNamespace<'a>,
    /// Operation-specific tail (register name/signature/metadata).
    pub extra: &'a [u8],
}

fn push_u16_field(out: &mut Vec<u8>, value: &str) -> Result<(), String> {
    if value.len() > EXT_FIELD_CAP {
        return Err(format!(
            "sigclient: extended field {} bytes exceeds cap {EXT_FIELD_CAP}",
            value.len()
        ));
    }
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Encode an `LX1` extended request frame. `extra` carries the
/// operation-specific fields after the namespace header (for
/// [`OP_REGISTER`]/[`OP_REGISTER_PERSONAL`]: three `u16`-length
/// strings `name`, `signature`, `metadata`).
pub fn encode_extended_request(
    digest: &[u8],
    op: u8,
    namespace: SigNamespace<'_>,
    extra: &[u8],
) -> Result<Vec<u8>, String> {
    if digest.len() != DIGEST_BYTES {
        return Err(format!(
            "sigclient: digest is {} bytes, expected {DIGEST_BYTES}",
            digest.len()
        ));
    }
    let mut payload = Vec::with_capacity(32 + 8 + extra.len());
    payload.extend_from_slice(digest);
    payload.extend_from_slice(&EXT_MAGIC);
    payload.push(op);
    push_u16_field(&mut payload, namespace.team)?;
    push_u16_field(&mut payload, namespace.user)?;
    push_u16_field(&mut payload, namespace.token)?;
    payload.extend_from_slice(extra);
    encode_frame(&REQUEST_MAGIC, &payload)
}

fn read_u16_field<'a>(payload: &'a [u8], pos: &mut usize) -> Result<&'a str, String> {
    if payload.len() - *pos < 2 {
        return Err("sigclient: truncated extended field length".to_string());
    }
    let len = u16::from_le_bytes([payload[*pos], payload[*pos + 1]]) as usize;
    *pos += 2;
    if len > EXT_FIELD_CAP {
        return Err(format!(
            "sigclient: extended field length {len} exceeds cap {EXT_FIELD_CAP}"
        ));
    }
    if payload.len() - *pos < len {
        return Err("sigclient: truncated extended field".to_string());
    }
    let text = std::str::from_utf8(&payload[*pos..*pos + len])
        .map_err(|_| "sigclient: extended field is not UTF-8".to_string())?;
    *pos += len;
    Ok(text)
}

/// Parse the payload of an `LX1` extended request. A 32-byte payload
/// is a legacy lookup and is not accepted here.
pub fn parse_extended_request(payload: &[u8]) -> Result<ExtendedRequest<'_>, String> {
    if payload.len() < DIGEST_BYTES + 5 {
        return Err("sigclient: truncated extended request".to_string());
    }
    if payload[DIGEST_BYTES..DIGEST_BYTES + 4] != EXT_MAGIC {
        return Err("sigclient: bad extended magic".to_string());
    }
    let mut digest = [0u8; DIGEST_BYTES];
    digest.copy_from_slice(&payload[..DIGEST_BYTES]);
    let op = payload[DIGEST_BYTES + 4];
    let mut pos = DIGEST_BYTES + 5;
    let team = read_u16_field(payload, &mut pos)?;
    let user = read_u16_field(payload, &mut pos)?;
    let token = read_u16_field(payload, &mut pos)?;
    Ok(ExtendedRequest {
        digest,
        op,
        namespace: SigNamespace { team, user, token },
        extra: &payload[pos..],
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigMatch {
    pub name: String,
    /// Prototype text sent by the server, or empty when it sent none.
    pub signature: String,
}

/// Timeout actually applied for `config`: 0 means
/// [`DEFAULT_TIMEOUT_MS`], anything above [`MAX_TIMEOUT_MS`] is
/// clamped, so a misconfigured client cannot hang a load forever.
pub fn effective_timeout_ms(config: &SigClientConfig) -> u64 {
    match config.timeout_ms {
        0 => DEFAULT_TIMEOUT_MS,
        v if v > MAX_TIMEOUT_MS => MAX_TIMEOUT_MS,
        v => v,
    }
}

// SHA-256 (FIPS 180-4), implemented here so the digest needs no
// external crate and is identical on client and server.

const SHA256_H: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8]) {
    debug_assert_eq!(block.len(), 64);
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        *word = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    );
    for i in 0..64 {
        let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let temp1 = h
            .wrapping_add(sum1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = sum0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    for (slot, value) in state
        .iter_mut()
        .zip([a, b, c, d, e, f, g, h].iter().copied())
    {
        *slot = slot.wrapping_add(value);
    }
}

/// SHA-256 digest of `data` (pure helper, also used for lookups).
pub fn sha256(data: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut state = SHA256_H;
    let mut blocks = data.chunks_exact(64);
    for block in &mut blocks {
        sha256_compress(&mut state, block);
    }
    let tail = blocks.remainder();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut final_block = [0u8; 128];
    final_block[..tail.len()].copy_from_slice(tail);
    final_block[tail.len()] = 0x80;
    let final_len = if tail.len() < 56 { 64 } else { 128 };
    final_block[final_len - 8..final_len].copy_from_slice(&bit_len.to_be_bytes());
    for block in final_block[..final_len].chunks_exact(64) {
        sha256_compress(&mut state, block);
    }
    let mut digest = [0u8; DIGEST_BYTES];
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Copy of `bytes` with every `[start, end)` range zeroed. Ranges
/// are clamped to the input; empty or out-of-range ranges are
/// ignored. Use for relocatable bytes, which differ between builds.
pub fn normalize_function_bytes(bytes: &[u8], zero_ranges: &[(usize, usize)]) -> Vec<u8> {
    let mut normalized = bytes.to_vec();
    for &(start, end) in zero_ranges {
        let start = start.min(normalized.len());
        let end = end.min(normalized.len());
        if start < end {
            normalized[start..end].fill(0);
        }
    }
    normalized
}

/// Lookup hash of raw function bytes: SHA-256, no normalisation.
pub fn function_hash(bytes: &[u8]) -> [u8; DIGEST_BYTES] {
    sha256(bytes)
}

/// Lookup hash after zeroing `zero_ranges` (see
/// [`normalize_function_bytes`]): SHA-256 of the normalised bytes.
pub fn normalized_function_hash(
    bytes: &[u8],
    zero_ranges: &[(usize, usize)],
) -> [u8; DIGEST_BYTES] {
    sha256(&normalize_function_bytes(bytes, zero_ranges))
}

/// Encode one frame: `magic`, payload length (u32le), payload.
/// Fails when the payload exceeds [`MAX_FRAME_BYTES`].
pub fn encode_frame(magic: &[u8; 4], payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "sigclient: frame payload {} bytes exceeds cap {MAX_FRAME_BYTES}",
            payload.len()
        ));
    }
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(magic);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Encode a request frame for a digest payload.
pub fn encode_request_frame(digest: &[u8]) -> Result<Vec<u8>, String> {
    encode_frame(&REQUEST_MAGIC, digest)
}

/// Encode a response payload (status, count, records) for `matches`.
pub fn encode_response_payload(matches: &[SigMatch]) -> Result<Vec<u8>, String> {
    encode_status_payload(u8::from(!matches.is_empty()), matches)
}

/// Encode a response payload with an explicit status byte:
/// [`STATUS_NO_MATCH`] (count 0), [`STATUS_MATCH`] (matches follow)
/// or [`STATUS_ERROR`] (one record with error code in `name` and
/// detail in `signature`).
pub fn encode_status_payload(status: u8, matches: &[SigMatch]) -> Result<Vec<u8>, String> {
    if matches.len() > MAX_MATCHES {
        return Err(format!(
            "sigclient: {} matches exceeds cap {MAX_MATCHES}",
            matches.len()
        ));
    }
    if status == STATUS_NO_MATCH && !matches.is_empty() {
        return Err("sigclient: no-match status with nonzero count".to_string());
    }
    if status != STATUS_NO_MATCH && matches.is_empty() {
        return Err("sigclient: status with zero count".to_string());
    }
    let mut payload = Vec::new();
    payload.push(status);
    payload.extend_from_slice(&(matches.len() as u32).to_le_bytes());
    for m in matches {
        if m.name.len() > MAX_NAME_BYTES || m.signature.len() > MAX_PROTOTYPE_BYTES {
            return Err("sigclient: match field exceeds cap".to_string());
        }
        payload.extend_from_slice(&(m.name.len() as u32).to_le_bytes());
        payload.extend_from_slice(m.name.as_bytes());
        payload.extend_from_slice(&(m.signature.len() as u32).to_le_bytes());
        payload.extend_from_slice(m.signature.as_bytes());
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "sigclient: frame payload {} bytes exceeds cap {MAX_FRAME_BYTES}",
            payload.len()
        ));
    }
    Ok(payload)
}

/// Encode a complete response frame for `matches`.
pub fn encode_response_frame(matches: &[SigMatch]) -> Result<Vec<u8>, String> {
    encode_frame(&RESPONSE_MAGIC, &encode_response_payload(matches)?)
}

/// Decode one frame from the front of `bytes`, checking the magic
/// and the length cap before trusting the length. Returns the
/// payload slice and the total frame size consumed.
pub fn decode_frame<'a>(
    bytes: &'a [u8],
    expected_magic: &[u8; 4],
) -> Result<(&'a [u8], usize), String> {
    if bytes.len() < 8 {
        return Err("sigclient: truncated frame header".to_string());
    }
    if bytes[..4] != *expected_magic {
        return Err(format!(
            "sigclient: bad frame magic {:02x?}, expected {expected_magic:02x?}",
            &bytes[..4]
        ));
    }
    let len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(format!(
            "sigclient: frame length {len} exceeds cap {MAX_FRAME_BYTES}"
        ));
    }
    if bytes.len() < 8 + len {
        return Err(format!(
            "sigclient: truncated frame payload ({} of {len} bytes)",
            bytes.len() - 8
        ));
    }
    Ok((&bytes[8..8 + len], 8 + len))
}

/// Decode a complete response frame from the front of `bytes`.
pub fn decode_response_frame(bytes: &[u8]) -> Result<(Vec<SigMatch>, usize), String> {
    let (payload, consumed) = decode_frame(bytes, &RESPONSE_MAGIC)?;
    Ok((parse_response_payload(payload)?, consumed))
}

fn read_u32le(payload: &[u8], pos: &mut usize) -> Result<u32, String> {
    if payload.len() - *pos < 4 {
        return Err("sigclient: truncated response payload".to_string());
    }
    let value = u32::from_le_bytes([
        payload[*pos],
        payload[*pos + 1],
        payload[*pos + 2],
        payload[*pos + 3],
    ]);
    *pos += 4;
    Ok(value)
}

fn read_field(payload: &[u8], pos: &mut usize, cap: usize, what: &str) -> Result<String, String> {
    let len = read_u32le(payload, pos)? as usize;
    if len > cap {
        return Err(format!("sigclient: {what} length {len} exceeds cap {cap}"));
    }
    if payload.len() - *pos < len {
        return Err(format!("sigclient: truncated response {what}"));
    }
    let text = String::from_utf8_lossy(&payload[*pos..*pos + len]).into_owned();
    *pos += len;
    Ok(text)
}

/// Parse a response payload into matches. Strict: unknown status,
/// a zero count with match status, field lengths over their caps,
/// truncation and trailing bytes are all errors.
pub fn parse_response_payload(payload: &[u8]) -> Result<Vec<SigMatch>, String> {
    let (status, matches) = parse_status_payload(payload)?;
    if status != STATUS_NO_MATCH && status != STATUS_MATCH {
        return Err(format!("sigclient: unknown response status {status}"));
    }
    Ok(matches)
}

/// Parse a response payload including [`STATUS_ERROR`] responses;
/// returns the status byte and its records. Strict about truncation,
/// field caps, zero counts on nonzero status and trailing bytes.
pub fn parse_status_payload(payload: &[u8]) -> Result<(u8, Vec<SigMatch>), String> {
    if payload.is_empty() {
        return Err("sigclient: empty response payload".to_string());
    }
    let status = payload[0];
    let mut pos = 1usize;
    let count = read_u32le(payload, &mut pos)? as usize;
    if count > MAX_MATCHES {
        return Err(format!(
            "sigclient: match count {count} exceeds cap {MAX_MATCHES}"
        ));
    }
    match status {
        STATUS_NO_MATCH => {
            if count != 0 {
                return Err("sigclient: no-match status with nonzero count".to_string());
            }
            if pos != payload.len() {
                return Err("sigclient: trailing bytes in response payload".to_string());
            }
            Ok((status, Vec::new()))
        }
        STATUS_MATCH | STATUS_ERROR => {
            if count == 0 {
                return Err("sigclient: status with zero count".to_string());
            }
            let mut matches = Vec::with_capacity(count);
            for _ in 0..count {
                let name = read_field(payload, &mut pos, MAX_NAME_BYTES, "name")?;
                let signature = read_field(payload, &mut pos, MAX_PROTOTYPE_BYTES, "prototype")?;
                matches.push(SigMatch { name, signature });
            }
            if pos != payload.len() {
                return Err("sigclient: trailing bytes in response payload".to_string());
            }
            Ok((status, matches))
        }
        other => Err(format!("sigclient: unknown response status {other}")),
    }
}

/// Decode every `-----BEGIN <label>-----` ... `-----END <label>-----`
/// PEM block into DER bytes (std-only base64 decoder).
pub fn pem_blocks(pem: &str, label: &str) -> Result<Vec<Vec<u8>>, String> {
    fn b64_val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    fn decode_b64(text: &str) -> Result<Vec<u8>, String> {
        let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        if bytes.len() % 4 != 0 {
            return Err("bad base64 length".to_string());
        }
        let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
        for chunk in bytes.chunks_exact(4) {
            let a = b64_val(chunk[0]).ok_or("bad base64 character")?;
            let b = b64_val(chunk[1]).ok_or("bad base64 character")?;
            let c = if chunk[2] == b'=' {
                0
            } else {
                b64_val(chunk[2]).ok_or("bad base64 character")?
            };
            let d = if chunk[3] == b'=' {
                0
            } else {
                b64_val(chunk[3]).ok_or("bad base64 character")?
            };
            out.push((a << 2) | (b >> 4));
            if chunk[2] != b'=' {
                out.push((b << 4) | (c >> 2));
            }
            if chunk[3] != b'=' {
                out.push((c << 6) | d);
            }
        }
        Ok(out)
    }
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut rest = pem;
    let mut blocks = Vec::new();
    while let Some(start) = rest.find(&begin) {
        rest = &rest[start + begin.len()..];
        let Some(stop) = rest.find(&end) else {
            return Err(format!("unterminated PEM block {label}"));
        };
        let body = &rest[..stop];
        blocks.push(decode_b64(body).map_err(|e| format!("sigclient: PEM {label}: {e}"))?);
        rest = &rest[stop + end.len()..];
    }
    if blocks.is_empty() {
        return Err(format!("sigclient: no PEM {label} block found"));
    }
    Ok(blocks)
}

/// Read one PEM file up to [`MAX_PEM_BYTES`], never allocating for more
/// than the cap. Shared by the client CA and the server cert/key paths.
pub(crate) fn read_pem_file(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{label} {}: {e}", path.display()))?;
    let mut limited = file.take(MAX_PEM_BYTES as u64 + 1);
    let mut pem = Vec::new();
    limited
        .read_to_end(&mut pem)
        .map_err(|e| format!("{label} {}: {e}", path.display()))?;
    if pem.len() > MAX_PEM_BYTES {
        return Err(format!(
            "{label} {} exceeds {MAX_PEM_BYTES} bytes",
            path.display()
        ));
    }
    Ok(pem)
}

/// Build a verified rustls client config: system roots plus `webpki-roots`
/// fallback, and any custom CA from `config.ca_cert`. Certificate and
/// hostname verification are always on; no dangerous configuration.
pub fn client_tls_config(config: &SigClientConfig) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    if let Some(path) = &config.ca_cert {
        let pem = read_pem_file(path, "sigclient CA")?;
        let text = std::str::from_utf8(&pem).map_err(|e| format!("sigclient CA: {e}"))?;
        for der in pem_blocks(text, "CERTIFICATE")? {
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| format!("sigclient CA: invalid certificate: {e}"))?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("sigclient TLS versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

pub(crate) trait RustlsConn {
    fn is_handshaking(&self) -> bool;
    fn wants_read(&self) -> bool;
    fn wants_write(&self) -> bool;
    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize>;
    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize>;
    fn process_new_packets(&mut self) -> Result<rustls::IoState, rustls::Error>;
    fn reader(&mut self) -> rustls::Reader<'_>;
    fn writer(&mut self) -> rustls::Writer<'_>;
}

impl RustlsConn for rustls::ClientConnection {
    fn is_handshaking(&self) -> bool {
        rustls::CommonState::is_handshaking(&***self)
    }
    fn wants_read(&self) -> bool {
        rustls::CommonState::wants_read(&***self)
    }
    fn wants_write(&self) -> bool {
        rustls::CommonState::wants_write(&***self)
    }
    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        rustls::ConnectionCommon::read_tls(&mut **self, rd)
    }
    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        rustls::ConnectionCommon::write_tls(&mut **self, wr)
    }
    fn process_new_packets(&mut self) -> Result<rustls::IoState, rustls::Error> {
        rustls::ConnectionCommon::process_new_packets(&mut **self)
    }
    fn reader(&mut self) -> rustls::Reader<'_> {
        rustls::ConnectionCommon::reader(&mut **self)
    }
    fn writer(&mut self) -> rustls::Writer<'_> {
        rustls::ConnectionCommon::writer(&mut **self)
    }
}

impl RustlsConn for rustls::ServerConnection {
    fn is_handshaking(&self) -> bool {
        rustls::CommonState::is_handshaking(&***self)
    }
    fn wants_read(&self) -> bool {
        rustls::CommonState::wants_read(&***self)
    }
    fn wants_write(&self) -> bool {
        rustls::CommonState::wants_write(&***self)
    }
    fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        rustls::ConnectionCommon::read_tls(&mut **self, rd)
    }
    fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        rustls::ConnectionCommon::write_tls(&mut **self, wr)
    }
    fn process_new_packets(&mut self) -> Result<rustls::IoState, rustls::Error> {
        rustls::ConnectionCommon::process_new_packets(&mut **self)
    }
    fn reader(&mut self) -> rustls::Reader<'_> {
        rustls::ConnectionCommon::reader(&mut **self)
    }
    fn writer(&mut self) -> rustls::Writer<'_> {
        rustls::ConnectionCommon::writer(&mut **self)
    }
}

/// Blocking TLS record pump over a `TcpStream`, with bounded per-record
/// reads and a total byte budget so a hostile peer cannot force
/// unbounded reads before certificate verification or framing checks.
pub(crate) struct TlsStream<C: RustlsConn> {
    stream: TcpStream,
    conn: C,
    io_bytes: usize,
    pending: Vec<u8>,
}

impl<C: RustlsConn> TlsStream<C> {
    pub(crate) fn new(stream: TcpStream, conn: C) -> Self {
        Self {
            stream,
            conn,
            io_bytes: 0,
            pending: Vec::new(),
        }
    }

    fn read_record(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            let mut buf = [0u8; MAX_TLS_RECORD_BYTES];
            let n = self.stream.read(&mut buf)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sigclient TLS: peer closed during handshake/IO",
                ));
            }
            self.budget(n)?;
            self.pending.extend_from_slice(&buf[..n]);
        }
        while !self.pending.is_empty() {
            let before = self.pending.len();
            let mut slice: &[u8] = &self.pending;
            let read = self.conn.read_tls(&mut slice)?;
            let consumed = before - slice.len();
            self.pending.drain(..consumed);
            self.budget(read)?;
            self.conn
                .process_new_packets()
                .map(|_| ())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if consumed == 0 {
                break;
            }
        }
        Ok(())
    }

    fn pump(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            let n = self.conn.write_tls(&mut self.stream)?;
            self.budget(n)?;
        }
        Ok(())
    }

    fn budget(&mut self, n: usize) -> io::Result<()> {
        self.io_bytes = self.io_bytes.saturating_add(n);
        if self.io_bytes > MAX_TLS_IO_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sigclient TLS: I/O byte budget exceeded",
            ));
        }
        Ok(())
    }

    /// Drive the handshake to completion without blocking for
    /// application data (rustls `wants_read` stays true once idle).
    pub(crate) fn complete_io(&mut self) -> io::Result<()> {
        while self.conn.is_handshaking() || self.conn.wants_write() {
            let mut progress = false;
            if self.conn.wants_write() {
                let n = self.conn.write_tls(&mut self.stream)?;
                self.budget(n)?;
                progress = true;
            }
            if self.conn.is_handshaking() && self.conn.wants_read() {
                self.read_record()?;
                progress = true;
            }
            if !progress {
                break;
            }
        }
        Ok(())
    }
}

impl<C: RustlsConn> Read for TlsStream<C> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.conn.reader().read(buf) {
                Ok(0) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Ok(n) => return Ok(n),
                Err(e) => return Err(e),
            }
            self.pump()?;
            self.read_record()?;
            self.pump()?;
        }
    }
}

impl<C: RustlsConn> Write for TlsStream<C> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.conn.writer().write(buf)?;
        self.conn.writer().flush()?;
        self.pump()?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.conn.writer().flush()?;
        self.pump()
    }
}

enum SigClientStreamKind {
    Plain(TcpStream),
    Tls(TlsStream<rustls::ClientConnection>),
}

/// A framed client transport: plaintext or verified TLS.
pub struct SigClientStream {
    kind: SigClientStreamKind,
}

impl Read for SigClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.kind {
            SigClientStreamKind::Plain(s) => s.read(buf),
            SigClientStreamKind::Tls(s) => s.read(buf),
        }
    }
}

impl Write for SigClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.kind {
            SigClientStreamKind::Plain(s) => s.write(buf),
            SigClientStreamKind::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.kind {
            SigClientStreamKind::Plain(s) => s.flush(),
            SigClientStreamKind::Tls(s) => s.flush(),
        }
    }
}

/// Connect, apply timeouts, and (when `config.tls`) perform a verified
/// TLS handshake. TLS failure is always fatal: never a plaintext fallback.
pub fn open_stream(config: &SigClientConfig, timeout: Duration) -> Result<SigClientStream, String> {
    let stream = connect(config, timeout).map_err(|e| match e {
        AttemptError::Fatal(msg) => msg,
        AttemptError::Truncated(msg) => msg,
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("sigclient read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("sigclient write timeout: {e}"))?;
    stream.set_nodelay(true).ok();
    if !config.tls {
        return Ok(SigClientStream {
            kind: SigClientStreamKind::Plain(stream),
        });
    }
    let name = config.server_name.as_deref().unwrap_or(&config.host);
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|e| format!("sigclient TLS server name {name:?}: {e}"))?;
    let tls_config = client_tls_config(config)?;
    let conn = rustls::ClientConnection::new(Arc::new(tls_config), server_name)
        .map_err(|e| format!("sigclient TLS client config: {e}"))?;
    let mut tls = TlsStream::new(stream, conn);
    tls.complete_io().map_err(|e| {
        format!(
            "sigclient TLS handshake with {}:{}: {e}",
            config.host, config.port
        )
    })?;
    Ok(SigClientStream {
        kind: SigClientStreamKind::Tls(tls),
    })
}

enum AttemptError {
    /// EOF before the full frame arrived; worth one retry.
    Truncated(String),
    /// Anything else: protocol, timeout, connect or write failure.
    Fatal(String),
}

fn read_frame(
    stream: &mut impl Read,
    expected_magic: &[u8; 4],
) -> Result<Option<Vec<u8>>, AttemptError> {
    let mut header = [0u8; 8];
    let mut filled = 0usize;
    while filled < header.len() {
        match stream.read(&mut header[filled..]) {
            Ok(0) => {
                return if filled == 0 {
                    Ok(None)
                } else {
                    Err(AttemptError::Truncated(format!(
                        "sigclient: truncated response header ({filled} of 8 bytes)"
                    )))
                };
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(AttemptError::Fatal(format!("sigclient read: {e}"))),
        }
    }
    if header[..4] != *expected_magic {
        return Err(AttemptError::Fatal(format!(
            "sigclient: bad response magic {:02x?}",
            &header[..4]
        )));
    }
    let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(AttemptError::Fatal(format!(
            "sigclient: response frame length {len} exceeds cap {MAX_FRAME_BYTES}"
        )));
    }
    let mut payload = vec![0u8; len];
    match stream.read_exact(&mut payload) {
        Ok(()) => Ok(Some(payload)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(AttemptError::Truncated(
            format!("sigclient: truncated response payload ({len} bytes announced)"),
        )),
        Err(e) => Err(AttemptError::Fatal(format!("sigclient read: {e}"))),
    }
}

fn connect(config: &SigClientConfig, timeout: Duration) -> Result<TcpStream, AttemptError> {
    let addrs: Vec<_> = (config.host.as_str(), config.port)
        .to_socket_addrs()
        .map_err(|e| {
            AttemptError::Fatal(format!(
                "sigclient resolve {}:{}: {e}",
                config.host, config.port
            ))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(AttemptError::Fatal(format!(
            "sigclient resolve {}:{}: no addresses",
            config.host, config.port
        )));
    }
    let mut last_err = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(AttemptError::Fatal(format!(
        "sigclient connect {}:{}: {}",
        config.host,
        config.port,
        last_err.expect("at least one address")
    )))
}

fn attempt(
    config: &SigClientConfig,
    request_frame: &[u8],
    timeout: Duration,
) -> Result<Option<Vec<SigMatch>>, AttemptError> {
    let mut stream = open_stream(config, timeout).map_err(AttemptError::Fatal)?;
    stream
        .write_all(request_frame)
        .map_err(|e| AttemptError::Fatal(format!("sigclient write: {e}")))?;
    match read_frame(&mut stream, &RESPONSE_MAGIC)? {
        None => Ok(None),
        Some(payload) => parse_response_payload(&payload)
            .map(Some)
            .map_err(AttemptError::Fatal),
    }
}

/// Look up an already-computed digest. The digest must be exactly
/// [`DIGEST_BYTES`] bytes, as produced by [`function_hash`].
pub fn lookup_digest(config: &SigClientConfig, digest: &[u8]) -> Result<Vec<SigMatch>, String> {
    if digest.len() != DIGEST_BYTES {
        return Err(format!(
            "sigclient: digest is {} bytes, expected {DIGEST_BYTES}",
            digest.len()
        ));
    }
    let request_frame = if config.user.is_some() || config.team.is_some() || config.token.is_some()
    {
        encode_extended_request(digest, OP_LOOKUP, SigNamespace::from_config(config), &[])?
    } else {
        encode_request_frame(digest)?
    };
    let timeout = Duration::from_millis(effective_timeout_ms(config));
    match attempt(config, &request_frame, timeout) {
        Ok(result) => Ok(result.unwrap_or_default()),
        Err(AttemptError::Fatal(msg)) => Err(msg),
        // EOF mid-frame: resend once on a fresh connection.
        Err(AttemptError::Truncated(_)) => match attempt(config, &request_frame, timeout) {
            Ok(result) => Ok(result.unwrap_or_default()),
            Err(AttemptError::Truncated(msg)) => Err(format!(
                "sigclient: truncated response frame after retry: {msg}"
            )),
            Err(AttemptError::Fatal(msg)) => Err(msg),
        },
    }
}

/// Look up library-function matches for raw function `key` bytes by
/// their SHA-256 hash (no normalisation; see
/// [`normalized_function_hash`] and [`lookup_normalized`] for
/// callers with relocatable bytes to zero). Empty input and input
/// over [`MAX_HASH_INPUT_BYTES`] are errors, reported without any
/// network traffic.
pub fn lookup(config: &SigClientConfig, key: &[u8]) -> Result<Vec<SigMatch>, String> {
    check_hash_input(key)?;
    lookup_digest(config, &function_hash(key))
}

/// Like [`lookup`], but zeroes `zero_ranges` in `key` before
/// hashing, so builds differing only in relocatable bytes match.
pub fn lookup_normalized(
    config: &SigClientConfig,
    key: &[u8],
    zero_ranges: &[(usize, usize)],
) -> Result<Vec<SigMatch>, String> {
    check_hash_input(key)?;
    lookup_digest(config, &normalized_function_hash(key, zero_ranges))
}

fn check_hash_input(key: &[u8]) -> Result<(), String> {
    if key.is_empty() {
        return Err("sigclient: empty function bytes".to_string());
    }
    if key.len() > MAX_HASH_INPUT_BYTES {
        return Err(format!(
            "sigclient: function bytes {} exceeds cap {MAX_HASH_INPUT_BYTES}",
            key.len()
        ));
    }
    Ok(())
}

/// Config from the environment (see the module docs for the exact
/// gating). `None` means disabled: no lookup should be attempted.
pub fn config_from_env() -> Option<SigClientConfig> {
    let raw = std::env::var(ENV_SIGCLIENT_VAR).ok()?;
    let raw = raw.trim();
    if raw.is_empty()
        || ["0", "off", "no", "none", "false"]
            .iter()
            .any(|off| raw.eq_ignore_ascii_case(off))
    {
        return None;
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((host, port)) => (host.trim(), port.trim().parse().unwrap_or(DEFAULT_PORT)),
        None => (raw, DEFAULT_PORT),
    };
    if host.is_empty() {
        return None;
    }
    let timeout_ms = std::env::var(ENV_SIGCLIENT_TIMEOUT_VAR)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_TIMEOUT_MS);
    let user = std::env::var(ENV_SIGCLIENT_USER_VAR)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let team = std::env::var(ENV_SIGCLIENT_TEAM_VAR)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let token = std::env::var(ENV_SIGCLIENT_TOKEN_VAR)
        .ok()
        .filter(|v| !v.is_empty());
    let tls = std::env::var(ENV_SIGCLIENT_TLS_VAR).ok().is_some_and(|v| {
        let v = v.trim();
        ["1", "true", "yes", "on"]
            .iter()
            .any(|on| v.eq_ignore_ascii_case(on))
    });
    let ca_cert = std::env::var(ENV_SIGCLIENT_CA_VAR)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let server_name = std::env::var(ENV_SIGCLIENT_SERVER_NAME_VAR)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    Some(SigClientConfig {
        host: host.to_string(),
        port,
        timeout_ms,
        user,
        team,
        token,
        tls,
        ca_cert,
        server_name,
    })
}

/// Env-gated lookup: `None` (immediately, no network) when the
/// environment disables SigClient, otherwise the matches, or `None`
/// when the lookup itself failed.
pub fn lookup_from_env(key: &[u8]) -> Option<Vec<SigMatch>> {
    lookup(&config_from_env()?, key).ok()
}

/// Client handle holding the configuration used for lookups.
pub struct SigClient {
    pub config: SigClientConfig,
}

impl SigClient {
    pub fn new(config: SigClientConfig) -> Self {
        Self { config }
    }

    pub fn lookup(&self, key: &[u8]) -> Result<Vec<SigMatch>, String> {
        lookup(&self.config, key)
    }

    pub fn lookup_digest(&self, digest: &[u8]) -> Result<Vec<SigMatch>, String> {
        lookup_digest(&self.config, digest)
    }

    pub fn lookup_normalized(
        &self,
        key: &[u8],
        zero_ranges: &[(usize, usize)],
    ) -> Result<Vec<SigMatch>, String> {
        lookup_normalized(&self.config, key, zero_ranges)
    }
}
