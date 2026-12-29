//! Model Context Protocol (MCP) server over stdio.
//!
//! One JSON-RPC 2.0 message per line on stdin/stdout (the MCP stdio
//! transport). Stdout carries protocol messages only; anything
//! diagnostic goes to stderr. One database per process: `dc_load`
//! replaces it. No new dependencies: a small JSON codec lives here
//! because the crate does not otherwise depend on serde_json.
//!
//! Addresses (`addr` arguments) accept a JSON integer, a decimal
//! string, or a `0x...` hex string.

use crate::model::Database;
use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

const PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "decompilation-craft";
const DEFAULT_SESSION: &str = "default";

// IDA fl_/dr_ cross-reference types mirrored by the scripting hosts.
const XREF_CODE_CALL: u64 = 17;
const XREF_CODE_COND_JUMP: u64 = 18;
const XREF_CODE_JUMP: u64 = 19;
const XREF_CODE_FLOW: u64 = 20;
const XREF_DATA_READ: u64 = 3;
const MAX_PATCH_BYTES: usize = 65536;
const MAX_PATTERN_BYTES: usize = 4096;
const MAX_LIST_LIMIT: usize = 1000;
const MAX_LIST_TEXT_BYTES: usize = 4096;
/// Maximum in-memory undo entries kept per database session.
pub const MAX_UNDO_ENTRIES: usize = 100;
const MAX_PENDING_NOTIFICATIONS: usize = 256;
/// Maximum byte length of one HTTP request header block.
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Maximum byte length of an HTTP JSON-RPC request body.
const MAX_HTTP_BODY_BYTES: usize = MAX_MCP_LINE_BYTES;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum byte length of one JSON-RPC request line.
pub const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum nesting depth accepted by the JSON parser.
pub const MAX_JSON_DEPTH: usize = 128;

// ---------------------------------------------------------------- JSON

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Integer, unsigned, or float-with-integral-value.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Int(v) if *v >= 0 => Some(*v as u64),
            Json::UInt(v) => Some(*v),
            Json::Float(v) if *v >= 0.0 && v.fract() == 0.0 => Some(*v as u64),
            _ => None,
        }
    }

    /// Address argument: int, decimal string, or `0x` hex string
    /// (a bare string that is not decimal falls back to hex, matching
    /// `crate::app::parse_hex`).
    pub fn as_addr(&self) -> Option<u64> {
        if let Some(v) = self.as_u64() {
            return Some(v);
        }
        let s = self.as_str()?.trim();
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()
        } else if let Ok(v) = s.parse::<u64>() {
            Some(v)
        } else {
            u64::from_str_radix(s, 16).ok()
        }
    }

    pub fn to_string_compact(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(v) => out.push_str(&v.to_string()),
            Json::UInt(v) => out.push_str(&v.to_string()),
            Json::Float(v) => {
                if v.is_finite() && v.fract() == 0.0 && v.abs() < 9.007_199_254_740_992e15 {
                    out.push_str(&(*v as i64).to_string());
                } else {
                    out.push_str(&v.to_string());
                }
            }
            Json::Str(s) => write_json_string(s, out),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Obj(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }
}

impl std::fmt::Display for Json {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_string_compact())
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parse a JSON value. Exposed for embedders and the integration
/// tests (the crate has no serde_json dependency).
pub fn parse_json(text: &str) -> Result<Json, String> {
    JsonParser::parse(text)
}

struct JsonParser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

impl JsonParser {
    fn parse(text: &str) -> Result<Json, String> {
        let mut p = JsonParser {
            chars: text.chars().collect(),
            pos: 0,
            depth: 0,
        };
        p.skip_ws();
        let value = p.value()?;
        p.skip_ws();
        if p.pos != p.chars.len() {
            return Err(format!("trailing characters at offset {}", p.pos));
        }
        Ok(value)
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: char) -> Result<(), String> {
        self.skip_ws();
        match self.bump() {
            Some(c) if c == expected => Ok(()),
            other => Err(format!(
                "expected '{expected}' at offset {}, found {other:?}",
                self.pos
            )),
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeds {MAX_JSON_DEPTH}"));
        }
        self.depth += 1;
        let result = self.value_inner();
        self.depth -= 1;
        result
    }

    fn value_inner(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some('{') => {
                self.pos += 1;
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    self.skip_ws();
                    let key = match self.value()? {
                        Json::Str(s) => s,
                        _ => {
                            return Err(format!(
                                "object key must be a string at offset {}",
                                self.pos
                            ));
                        }
                    };
                    self.expect(':')?;
                    let value = self.value()?;
                    pairs.push((key, value));
                    self.skip_ws();
                    match self.bump() {
                        Some(',') => continue,
                        Some('}') => break,
                        other => {
                            return Err(format!(
                                "expected ',' or '}}' at offset {}, found {other:?}",
                                self.pos
                            ));
                        }
                    }
                }
                Ok(Json::Obj(pairs))
            }
            Some('[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value()?);
                    self.skip_ws();
                    match self.bump() {
                        Some(',') => continue,
                        Some(']') => break,
                        other => {
                            return Err(format!(
                                "expected ',' or ']' at offset {}, found {other:?}",
                                self.pos
                            ));
                        }
                    }
                }
                Ok(Json::Arr(items))
            }
            Some('"') => Ok(Json::Str(self.string()?)),
            Some('t') => self.literal("true", Json::Bool(true)),
            Some('f') => self.literal("false", Json::Bool(false)),
            Some('n') => self.literal("null", Json::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            other => Err(format!(
                "unexpected character {other:?} at offset {}",
                self.pos
            )),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        for expected in word.chars() {
            if self.bump() != Some(expected) {
                return Err(format!("invalid literal at offset {}", self.pos));
            }
        }
        Ok(value)
    }

    fn string(&mut self) -> Result<String, String> {
        // Opening quote is current.
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err("unterminated string".to_string()),
                Some('"') => return Ok(out),
                Some('\\') => match self.bump() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('b') => out.push('\u{08}'),
                    Some('f') => out.push('\u{0c}'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => {
                        let hi = self.hex4()?;
                        if (0xD800..0xDC00).contains(&hi)
                            && self.peek() == Some('\\')
                            && self.chars.get(self.pos + 1) == Some(&'u')
                        {
                            self.pos += 2;
                            let lo = self.hex4()?;
                            if (0xDC00..0xE000).contains(&lo) {
                                let combined =
                                    0x1_0000 + (((hi & 0x3FF) as u32) << 10) + (lo & 0x3FF) as u32;
                                out.push(char::from_u32(combined).unwrap_or('\u{FFFD}'));
                            } else {
                                out.push('\u{FFFD}');
                                out.push(char::from_u32(lo as u32).unwrap_or('\u{FFFD}'));
                            }
                        } else {
                            out.push(char::from_u32(hi as u32).unwrap_or('\u{FFFD}'));
                        }
                    }
                    other => {
                        return Err(format!("invalid escape {other:?} at offset {}", self.pos));
                    }
                },
                Some(c) => out.push(c),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let c = self.bump().ok_or("unterminated \\u escape")?;
            let digit = c.to_digit(16).ok_or("invalid hex digit in \\u escape")?;
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-'))
        {
            self.pos += 1;
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        // Non-negative integers parse as UInt so values round-trip
        // (and ids/addresses above i64::MAX keep their full range).
        if !text.starts_with('-') {
            if let Ok(v) = text.parse::<u64>() {
                return Ok(Json::UInt(v));
            }
        }
        if let Ok(v) = text.parse::<i64>() {
            return Ok(Json::Int(v));
        }
        text.parse::<f64>()
            .map(Json::Float)
            .map_err(|_| format!("invalid number '{text}'"))
    }
}

// ---------------------------------------------------------------- server

#[derive(Clone, Debug)]
enum RenameKind {
    Function,
    DataSymbol,
}

#[derive(Clone, Debug)]
enum UndoEntry {
    Rename {
        addr: u64,
        kind: RenameKind,
        old_name: Option<String>,
        new_name: String,
    },
    Comment {
        addr: u64,
        old_comment: Option<String>,
        new_comment: String,
    },
    Patch {
        addr: u64,
        segment: String,
        segment_index: usize,
        offset: usize,
        old: Vec<u8>,
        new: Vec<u8>,
    },
    AddXref {
        xref: crate::model::ExtraXref,
    },
    DelXref {
        removed: Vec<(usize, crate::model::ExtraXref)>,
    },
}

impl UndoEntry {
    fn action_name(&self) -> &'static str {
        match self {
            UndoEntry::Rename { .. } => "rename",
            UndoEntry::Comment { .. } => "set_comment",
            UndoEntry::Patch { .. } => "patch_bytes",
            UndoEntry::AddXref { .. } => "add_xref",
            UndoEntry::DelXref { .. } => "del_xref",
        }
    }
}

#[derive(Default)]
struct SessionState {
    db: Option<Database>,
    loaded_path: Option<String>,
    loaded_state: Option<crate::project::ProjectState>,
    undo: Vec<UndoEntry>,
    redo: Vec<UndoEntry>,
}

pub struct McpServer {
    pub db: Option<Database>,
    pub loaded_path: Option<String>,
    pub loaded_state: Option<crate::project::ProjectState>,
    undo: Vec<UndoEntry>,
    redo: Vec<UndoEntry>,
    current_session: String,
    sessions: BTreeMap<String, SessionState>,
    pending_notifications: Vec<String>,
    log_level: Option<u8>,
    progress_token: Option<Json>,
    debugger: Option<crate::debugger::Debugger>,
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl McpServer {
    pub fn new() -> Self {
        Self {
            db: None,
            loaded_path: None,
            loaded_state: None,
            undo: Vec::new(),
            redo: Vec::new(),
            current_session: DEFAULT_SESSION.to_string(),
            sessions: BTreeMap::new(),
            pending_notifications: Vec::new(),
            log_level: None,
            progress_token: None,
            debugger: None,
        }
    }

    fn take_current_state(&mut self) -> SessionState {
        SessionState {
            db: self.db.take(),
            loaded_path: self.loaded_path.take(),
            loaded_state: self.loaded_state.take(),
            undo: std::mem::take(&mut self.undo),
            redo: std::mem::take(&mut self.redo),
        }
    }

    fn install_state(&mut self, state: SessionState) {
        self.db = state.db;
        self.loaded_path = state.loaded_path;
        self.loaded_state = state.loaded_state;
        self.undo = state.undo;
        self.redo = state.redo;
    }

    fn activate_session(&mut self, requested: Option<String>) -> Result<(), (i64, String)> {
        let Some(id) = requested else {
            return Ok(());
        };
        if id == self.current_session {
            return Ok(());
        }
        let Some(target) = self.sessions.remove(&id) else {
            return Err((
                -32602,
                format!("unknown session '{id}': call dc_load with session '{id}' first"),
            ));
        };
        let old_id = self.current_session.clone();
        let old = self.take_current_state();
        if old.db.is_some() {
            self.sessions.insert(old_id, old);
        }
        self.current_session = id;
        self.install_state(target);
        Ok(())
    }

    fn push_undo(&mut self, entry: UndoEntry) {
        self.redo.clear();
        self.undo.push(entry);
        if self.undo.len() > MAX_UNDO_ENTRIES {
            let excess = self.undo.len() - MAX_UNDO_ENTRIES;
            self.undo.drain(0..excess);
        }
    }

    fn push_notification(&mut self, method: &str, params: Json) {
        let message = Json::Obj(vec![
            ("jsonrpc".into(), Json::Str("2.0".into())),
            ("method".into(), Json::Str(method.into())),
            ("params".into(), params),
        ])
        .to_string_compact();
        if self.pending_notifications.len() >= MAX_PENDING_NOTIFICATIONS {
            self.pending_notifications.remove(0);
        }
        self.pending_notifications.push(message);
    }

    fn notify_log(&mut self, level: &str, data: &str) {
        let Some(configured) = self.log_level else {
            return;
        };
        if log_level_rank(level) < configured {
            return;
        }
        self.push_notification(
            "notifications/message",
            Json::Obj(vec![
                ("level".into(), Json::Str(level.into())),
                ("logger".into(), Json::Str(SERVER_NAME.into())),
                ("data".into(), Json::Str(data.into())),
            ]),
        );
    }

    fn notify_progress(&mut self, progress: u64, total: u64, message: &str) {
        let Some(token) = self.progress_token.clone() else {
            return;
        };
        self.push_notification(
            "notifications/progress",
            Json::Obj(vec![
                ("progressToken".into(), token),
                ("progress".into(), Json::UInt(progress)),
                ("total".into(), Json::UInt(total)),
                ("message".into(), Json::Str(message.into())),
            ]),
        );
    }

    /// Drain queued server-to-client JSON-RPC notifications (each has no
    /// `id`). Call after `handle_line` on transports that deliver them.
    pub fn drain_notifications(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_notifications)
    }

    /// Handle one input line. Returns the JSON-RPC response line, or
    /// `None` for notifications (and blank lines), which get no reply.
    /// Takes `&mut self` because `dc_load`/`dc_rename` mutate the
    /// held database.
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let content_len = line.trim_end_matches(|c| c == '\n' || c == '\r').len();
        if content_len > MAX_MCP_LINE_BYTES {
            return Some(error_response(
                Json::Null,
                -32700,
                &format!("parse error: line exceeds {MAX_MCP_LINE_BYTES} bytes"),
            ));
        }
        let request = match JsonParser::parse(trimmed) {
            Ok(v) => v,
            Err(e) => {
                return Some(error_response(
                    Json::Null,
                    -32700,
                    &format!("parse error: {e}"),
                ));
            }
        };
        if !matches!(request, Json::Obj(_)) {
            return Some(error_response(
                Json::Null,
                -32600,
                "invalid request: expected a JSON object",
            ));
        }
        let id = request.get("id").cloned();
        let method = match request.get("method").and_then(Json::as_str) {
            Some(m) => m.to_string(),
            None => {
                return match id {
                    // A message with an id but no method is invalid;
                    // a message with neither is ignored.
                    Some(id) => Some(error_response(
                        id,
                        -32600,
                        "invalid request: missing method",
                    )),
                    None => None,
                };
            }
        };
        // Notifications have no id and never get a response.
        if id.is_none() || method.starts_with("notifications/") {
            return None;
        }
        let id = id.unwrap_or(Json::Null);
        let params = request.get("params").cloned().unwrap_or(Json::Null);
        match method.as_str() {
            "initialize" => Some(success_response(
                id,
                Json::Obj(vec![
                    ("protocolVersion".into(), Json::Str(PROTOCOL_VERSION.into())),
                    (
                        "capabilities".into(),
                        Json::Obj(vec![
                            ("tools".into(), Json::Obj(vec![])),
                            ("logging".into(), Json::Obj(vec![])),
                        ]),
                    ),
                    (
                        "serverInfo".into(),
                        Json::Obj(vec![
                            ("name".into(), Json::Str(SERVER_NAME.into())),
                            (
                                "version".into(),
                                Json::Str(env!("CARGO_PKG_VERSION").into()),
                            ),
                        ]),
                    ),
                ]),
            )),
            "ping" => Some(success_response(id, Json::Obj(vec![]))),
            "logging/setLevel" => match params.get("level").and_then(Json::as_str) {
                Some(level) if log_level_rank_opt(level).is_some() => {
                    self.log_level = log_level_rank_opt(level);
                    Some(success_response(id, Json::Obj(vec![])))
                }
                _ => Some(error_response(
                    id,
                    -32602,
                    "logging/setLevel: invalid or missing 'level' (debug, info, notice, warning, error, critical, alert, emergency)",
                )),
            },
            "tools/list" => Some(success_response(
                id,
                Json::Obj(vec![("tools".into(), tools_list())]),
            )),
            "tools/call" => {
                self.progress_token = params
                    .get("_meta")
                    .and_then(|m| m.get("progressToken"))
                    .filter(|t| matches!(t, Json::Str(_) | Json::Int(_) | Json::UInt(_)))
                    .cloned();
                let result = self.call_tool(&params);
                self.progress_token = None;
                match result {
                    Ok((structured, text)) => {
                        let text = text.unwrap_or_else(|| structured.to_string_compact());
                        Some(success_response(
                            id,
                            Json::Obj(vec![
                                (
                                    "content".into(),
                                    Json::Arr(vec![Json::Obj(vec![
                                        ("type".into(), Json::Str("text".into())),
                                        ("text".into(), Json::Str(text)),
                                    ])]),
                                ),
                                ("structuredContent".into(), structured),
                                ("isError".into(), Json::Bool(false)),
                            ]),
                        ))
                    }
                    Err((code, message)) => Some(error_response(id, code, &message)),
                }
            }
            _ => Some(error_response(
                id,
                -32601,
                &format!("method not found: {method}"),
            )),
        }
    }

    fn require_db(&self) -> Result<&Database, (i64, String)> {
        self.db
            .as_ref()
            .ok_or_else(|| (-32001, "no database loaded: call dc_load first".to_string()))
    }

    fn require_db_mut(&mut self) -> Result<&mut Database, (i64, String)> {
        self.db
            .as_mut()
            .ok_or_else(|| (-32001, "no database loaded: call dc_load first".to_string()))
    }

    /// Returns (structuredContent, optional plain-text override).
    fn call_tool(&mut self, params: &Json) -> Result<(Json, Option<String>), (i64, String)> {
        let name = params
            .get("name")
            .and_then(Json::as_str)
            .ok_or((-32602, "tools/call: missing string params.name".to_string()))?;
        let args_obj = match params.get("arguments") {
            None | Some(Json::Null) => Json::Obj(vec![]),
            Some(v @ Json::Obj(_)) => v.clone(),
            Some(_) => {
                return Err((
                    -32602,
                    "tools/call: 'arguments' must be an object".to_string(),
                ));
            }
        };
        let session_scoped = matches!(
            name,
            "dc_list_functions"
                | "dc_find_functions"
                | "dc_get_function"
                | "dc_disassemble"
                | "dc_decompile"
                | "dc_read_bytes"
                | "dc_patch_bytes"
                | "dc_search_bytes"
                | "dc_add_xref"
                | "dc_del_xref"
                | "dc_list_xrefs"
                | "dc_list_segments"
                | "dc_list_strings"
                | "dc_list_imports"
                | "dc_dump_types"
                | "dc_rename"
                | "dc_set_comment"
                | "dc_save_project"
                | "dc_export_binary"
                | "dc_undo"
                | "dc_redo"
        );
        if session_scoped {
            let session = arg_opt_string(&args_obj, "session")?;
            self.activate_session(session)?;
        }
        match name {
            "dc_load" => self.tool_load(&args_obj),
            "dc_list_backends" => Ok((backends_json(), None)),
            "dc_list_sessions" => Ok((self.sessions_json(), None)),
            "dc_close_session" => self.close_session(&args_obj),
            "dc_demangle" => {
                let name = args_obj
                    .get("name")
                    .or_else(|| args_obj.get("symbol"))
                    .and_then(Json::as_str)
                    .ok_or((
                        -32602,
                        "dc_demangle: missing string 'name'".to_string(),
                    ))?;
                if name.len() > 65536 {
                    return Err((-32602, "dc_demangle: 'name' exceeds 65536 bytes".to_string()));
                }
                let demangled = crate::symbols::demangle::demangle(name);
                let changed = demangled != name;
                Ok((
                    Json::Obj(vec![
                        ("name".into(), Json::Str(name.into())),
                        ("demangled".into(), Json::Str(demangled)),
                        ("changed".into(), Json::Bool(changed)),
                    ]),
                    None,
                ))
            }
            "dc_list_functions" => {
                let db = self.require_db()?;
                Ok((list_functions_json(db, &args_obj), None))
            }
            "dc_find_functions" => {
                let db = self.require_db()?;
                Ok((find_functions_json(db, &args_obj), None))
            }
            "dc_list_strings" => {
                let db = self.require_db()?;
                Ok((list_strings_json(db, &args_obj), None))
            }
            "dc_list_imports" => {
                let db = self.require_db()?;
                Ok((list_imports_json(db, &args_obj), None))
            }
            "dc_list_xrefs" => {
                let addr = arg_addr(&args_obj, "addr")?;
                let db = self.require_db()?;
                Ok((list_xrefs_json(db, addr, &args_obj)?, None))
            }
            "dc_dump_types" => {
                let db = self.require_db()?;
                Ok((dump_types_json(db, &args_obj), None))
            }
            "dc_get_function" => {
                let addr = arg_addr(&args_obj, "addr")?;
                let db = self.require_db()?;
                let idx = db
                    .function_index_at(addr)
                    .ok_or_else(|| (-32602, format!("no function contains address 0x{addr:x}")))?;
                Ok((function_json(&db.functions[idx], true), None))
            }
            "dc_disassemble" => {
                let addr = arg_addr(&args_obj, "addr")?;
                let count = arg_usize(&args_obj, "count").unwrap_or(100).min(1000);
                let db = self.require_db()?;
                Ok((disassemble_json(db, addr, count)?, None))
            }
            "dc_decompile" => {
                let addr = arg_addr(&args_obj, "addr")?;
                let backend_id = args_obj
                    .get("backend")
                    .and_then(Json::as_str)
                    .unwrap_or("hexrays")
                    .to_string();
                if !known_backend(&backend_id) {
                    return Err((
                        -32602,
                        format!(
                            "unknown backend '{backend_id}' (known: {})",
                            backend_ids().join(", ")
                        ),
                    ));
                }
                let func = {
                    let db = self.require_db()?;
                    let idx = db.function_index_at(addr).ok_or_else(|| {
                        (-32602, format!("no function contains address 0x{addr:x}"))
                    })?;
                    db.functions[idx].clone()
                };
                let backend = crate::decompilers::by_id(&backend_id);
                self.notify_progress(1, 2, "decompiling");
                self.notify_log(
                    "info",
                    &format!(
                        "dc_decompile: {} function at 0x{:x} with {}",
                        func.name, func.addr, backend_id
                    ),
                );
                let lines = {
                    let db = self.require_db()?;
                    backend.decompile(db, &func)
                };
                let text_lines: Vec<String> = lines.iter().map(|l| l.plain()).collect();
                let text = text_lines.join("\n");
                let mut structured = function_json(&func, false);
                if let Json::Obj(pairs) = &mut structured {
                    pairs.push(("backend".into(), Json::Str(backend.id().into())));
                    pairs.push((
                        "pseudocode".into(),
                        Json::Arr(text_lines.iter().map(|l| Json::Str(l.clone())).collect()),
                    ));
                    pairs.push(("text".into(), Json::Str(text.clone())));
                }
                self.notify_progress(2, 2, "decompiled");
                self.notify_log(
                    "info",
                    &format!("dc_decompile: {} line(s) for 0x{:x}", text_lines.len(), func.addr),
                );
                Ok((structured, Some(text)))
            }
            "dc_read_bytes" => {
                let addr = arg_addr(&args_obj, "addr")?;
                let len = arg_usize(&args_obj, "len").unwrap_or(16).min(65536);
                let db = self.require_db()?;
                let bytes = db.bytes_at(addr, len);
                let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
                Ok((
                    Json::Obj(vec![
                        ("addr".into(), Json::Str(format!("0x{addr:x}"))),
                        ("len".into(), Json::UInt(bytes.len() as u64)),
                        ("hex".into(), Json::Str(hex)),
                    ]),
                    None,
                ))
            }
            "dc_patch_bytes" => {
                let addr = arg_addr(&args_obj, "addr")?;
                let hex_s = args_obj.get("hex_bytes").and_then(Json::as_str).ok_or((
                    -32602,
                    "dc_patch_bytes: missing string 'hex_bytes'".to_string(),
                ))?;
                let bytes = parse_hex_bytes(hex_s)?;
                let count = bytes.len();
                let (outcome, target) = {
                    let db = self.require_db_mut()?;
                    let target = capture_patch_target(db, addr, count);
                    let outcome = patch_db_bytes(db, addr, &bytes)?;
                    (outcome, target)
                };
                if outcome.changed {
                    if let Some((segment_index, segment, offset, old)) = target {
                        self.push_undo(UndoEntry::Patch {
                            addr,
                            segment,
                            segment_index,
                            offset,
                            old,
                            new: bytes,
                        });
                    }
                }
                Ok((
                    Json::Obj(vec![
                        ("addr".into(), addr_json(addr)),
                        ("segment".into(), Json::Str(outcome.segment)),
                        ("count".into(), Json::UInt(count as u64)),
                        ("changed".into(), Json::Bool(outcome.changed)),
                        ("hex".into(), Json::Str(outcome.hex)),
                    ]),
                    None,
                ))
            }
            "dc_search_bytes" => {
                let pattern_s = args_obj
                    .get("pattern")
                    .or_else(|| args_obj.get("hex"))
                    .or_else(|| args_obj.get("bytes"))
                    .and_then(Json::as_str)
                    .ok_or((
                        -32602,
                        "dc_search_bytes: missing string 'pattern'".to_string(),
                    ))?
                    .to_string();
                let limit = arg_usize(&args_obj, "limit").unwrap_or(100).min(MAX_LIST_LIMIT);
                let db = self.require_db()?;
                Ok((search_bytes_json(db, &pattern_s, limit)?, None))
            }
            "dc_add_xref" => {
                let frm = arg_addr(&args_obj, "frm")?;
                let to = arg_addr(&args_obj, "to")?;
                let ty = arg_opt_u64(&args_obj, "ty")?.unwrap_or(XREF_CODE_FLOW);
                let iscode = match args_obj.get("iscode") {
                    Some(Json::Bool(b)) => *b,
                    None | Some(Json::Null) => !(1..=5).contains(&ty),
                    _ => {
                        return Err((
                            -32602,
                            "dc_add_xref: invalid 'iscode' (expected boolean)".to_string(),
                        ));
                    }
                };
                let xref = crate::model::ExtraXref {
                    frm,
                    to,
                    ty,
                    iscode,
                };
                let added = {
                    let db = self.require_db_mut()?;
                    let already = derived_xref(db, frm, to, ty)
                        || db
                            .extra_xrefs
                            .iter()
                            .any(|x| x.frm == frm && x.to == to && x.ty == ty);
                    if !already {
                        db.extra_xrefs.push(xref.clone());
                    }
                    !already
                };
                if added {
                    self.push_undo(UndoEntry::AddXref {
                        xref: xref.clone(),
                    });
                }
                Ok((
                    Json::Obj(vec![
                        ("frm".into(), addr_json(frm)),
                        ("to".into(), addr_json(to)),
                        ("ty".into(), Json::UInt(ty)),
                        ("iscode".into(), Json::Bool(iscode)),
                        ("added".into(), Json::Bool(added)),
                    ]),
                    None,
                ))
            }
            "dc_del_xref" => {
                let frm = arg_addr(&args_obj, "frm")?;
                let to = arg_addr(&args_obj, "to")?;
                let ty = arg_opt_u64(&args_obj, "ty")?;
                let removed = {
                    let db = self.require_db_mut()?;
                    let mut removed = Vec::new();
                    let mut index = 0usize;
                    db.extra_xrefs.retain(|x| {
                        let matches =
                            x.frm == frm && x.to == to && ty.map_or(true, |t| x.ty == t);
                        if matches {
                            removed.push((index, x.clone()));
                        }
                        index += 1;
                        !matches
                    });
                    removed
                };
                let count = removed.len();
                if !removed.is_empty() {
                    self.push_undo(UndoEntry::DelXref { removed });
                }
                Ok((
                    Json::Obj(vec![
                        ("frm".into(), addr_json(frm)),
                        ("to".into(), addr_json(to)),
                        ("removed".into(), Json::UInt(count as u64)),
                    ]),
                    None,
                ))
            }
            "dc_list_segments" => {
                let db = self.require_db()?;
                Ok((segments_json(db), None))
            }
            "dc_rename" => {
                let addr = arg_addr(&args_obj, "addr")?;
                let new_name = args_obj
                    .get("name")
                    .and_then(Json::as_str)
                    .ok_or((-32602, "dc_rename: missing string 'name'".to_string()))?
                    .to_string();
                if new_name.is_empty() {
                    return Err((-32602, "dc_rename: empty name".to_string()));
                }
                let (kind, old_name, changed) = {
                    let db = self.require_db_mut()?;
                    if let Some(func) = db.functions.iter_mut().find(|f| f.addr == addr) {
                        let old = func.name.clone();
                        let changed = old != new_name;
                        func.name = new_name.clone();
                        ("function", Some(old), changed)
                    } else {
                        let old = db
                            .data_symbols
                            .iter()
                            .find(|(a, _)| *a == addr)
                            .map(|(_, n)| n.clone());
                        let changed = old.as_deref() != Some(new_name.as_str());
                        if let Some((_, existing)) =
                            db.data_symbols.iter_mut().find(|(a, _)| *a == addr)
                        {
                            *existing = new_name.clone();
                        } else {
                            db.data_symbols.push((addr, new_name.clone()));
                        }
                        ("data_symbol", old, changed)
                    }
                };
                if changed {
                    self.push_undo(UndoEntry::Rename {
                        addr,
                        kind: if kind == "function" {
                            RenameKind::Function
                        } else {
                            RenameKind::DataSymbol
                        },
                        old_name,
                        new_name: new_name.clone(),
                    });
                }
                Ok((
                    Json::Obj(vec![
                        ("addr".into(), Json::Str(format!("0x{addr:x}"))),
                        ("name".into(), Json::Str(new_name)),
                        ("kind".into(), Json::Str(kind.into())),
                    ]),
                    None,
                ))
            }
            "dc_set_comment" => {
                let addr = arg_addr(&args_obj, "addr")?;
                let comment = args_obj
                    .get("comment")
                    .and_then(Json::as_str)
                    .ok_or((
                        -32602,
                        "dc_set_comment: missing string 'comment'".to_string(),
                    ))?
                    .to_string();
                let (old_comment, changed) = {
                    let db = self.require_db_mut()?;
                    let instruction = db
                        .functions
                        .iter_mut()
                        .flat_map(|f| f.instructions.iter_mut())
                        .find(|ins| ins.addr == addr);
                    let Some(ins) = instruction else {
                        return Err((-32602, format!("no instruction at address 0x{addr:x}")));
                    };
                    let old = ins.comment.clone();
                    let changed = old.as_deref() != Some(comment.as_str());
                    ins.comment = Some(comment.clone());
                    (old, changed)
                };
                if changed {
                    self.push_undo(UndoEntry::Comment {
                        addr,
                        old_comment,
                        new_comment: comment.clone(),
                    });
                }
                Ok((
                    Json::Obj(vec![
                        ("addr".into(), Json::Str(format!("0x{addr:x}"))),
                        ("comment".into(), Json::Str(comment)),
                    ]),
                    None,
                ))
            }
            "dc_save_project" => {
                let path = args_obj
                    .get("path")
                    .and_then(Json::as_str)
                    .ok_or((-32602, "dc_save_project: missing string 'path'".to_string()))?
                    .to_string();
                let db = self.require_db()?;
                let mut state = self.loaded_state.clone().unwrap_or_default();
                if state.backend.is_empty() {
                    state.backend = "hexrays".to_string();
                }
                let text = crate::project::save(db, &state);
                let len = text.len();
                self.notify_log("info", &format!("dc_save_project: writing {path}"));
                std::fs::write(&path, &text)
                    .map_err(|e| (-32603, format!("dc_save_project: {path}: {e}")))?;
                Ok((
                    Json::Obj(vec![
                        ("path".into(), Json::Str(path)),
                        ("bytes".into(), Json::UInt(len as u64)),
                        ("session".into(), Json::Str(self.current_session.clone())),
                    ]),
                    None,
                ))
            }
            "dc_export_binary" => self.tool_export_binary(&args_obj),
            "dc_undo" => self.tool_history(false),
            "dc_redo" => self.tool_history(true),
            "dc_debug_start" => self.tool_debug_start(&args_obj),
            "dc_debug_break" => self.tool_debug_break(&args_obj),
            "dc_debug_continue" => self.tool_debug_continue(false),
            "dc_debug_step" => self.tool_debug_continue(true),
            "dc_debug_registers" => self.tool_debug_registers(&args_obj),
            "dc_debug_read_memory" => self.tool_debug_read_memory(&args_obj),
            "dc_debug_write_memory" => self.tool_debug_write_memory(&args_obj),
            "dc_debug_kill" => self.tool_debug_kill(),
            _ => Err((-32602, format!("unknown tool: {name}"))),
        }
    }

    fn sessions_json(&self) -> Json {
        let mut sessions: Vec<Json> = Vec::new();
        let mut push_entry = |id: &str,
                              current: bool,
                              db: Option<&Database>,
                              path: Option<&String>,
                              undo: usize,
                              redo: usize| {
            if let Some(db) = db {
                sessions.push(Json::Obj(vec![
                    ("session".into(), Json::Str(id.into())),
                    ("current".into(), Json::Bool(current)),
                    (
                        "path".into(),
                        path.cloned()
                            .map(Json::Str)
                            .unwrap_or(Json::Null),
                    ),
                    ("arch".into(), Json::Str(db.arch.clone())),
                    ("isa".into(), Json::Str(db.isa.clone())),
                    ("format".into(), Json::Str(db.format.clone())),
                    (
                        "function_count".into(),
                        Json::UInt(db.functions.len() as u64),
                    ),
                    (
                        "segment_count".into(),
                        Json::UInt(db.segments.len() as u64),
                    ),
                    ("undo_depth".into(), Json::UInt(undo as u64)),
                    ("redo_depth".into(), Json::UInt(redo as u64)),
                ]));
            }
        };
        push_entry(
            &self.current_session,
            true,
            self.db.as_ref(),
            self.loaded_path.as_ref(),
            self.undo.len(),
            self.redo.len(),
        );
        for (id, state) in &self.sessions {
            push_entry(
                id,
                false,
                state.db.as_ref(),
                state.loaded_path.as_ref(),
                state.undo.len(),
                state.redo.len(),
            );
        }
        Json::Obj(vec![
            ("current".into(), Json::Str(self.current_session.clone())),
            ("count".into(), Json::UInt(sessions.len() as u64)),
            ("sessions".into(), Json::Arr(sessions)),
        ])
    }

    fn close_session(&mut self, args: &Json) -> Result<(Json, Option<String>), (i64, String)> {
        let requested = arg_opt_string(args, "session")?;
        let target = requested.unwrap_or_else(|| self.current_session.clone());
        if target == self.current_session {
            if self.db.is_none() {
                return Err((-32602, format!("no loaded session '{target}'")));
            }
            self.db = None;
            self.loaded_path = None;
            self.loaded_state = None;
            self.undo.clear();
            self.redo.clear();
            let next = self.sessions.keys().next().cloned();
            if let Some(next_id) = next {
                let state = self.sessions.remove(&next_id).expect("key just read");
                self.current_session = next_id;
                self.install_state(state);
            } else {
                self.current_session = DEFAULT_SESSION.to_string();
            }
            let remaining = self.sessions.len() + usize::from(self.db.is_some());
            Ok((
                Json::Obj(vec![
                    ("closed".into(), Json::Str(target)),
                    ("current".into(), Json::Str(self.current_session.clone())),
                    ("sessions_remaining".into(), Json::UInt(remaining as u64)),
                ]),
                None,
            ))
        } else if let Some(state) = self.sessions.remove(&target) {
            if state.db.is_none() {
                return Err((-32602, format!("no loaded session '{target}'")));
            }
            let remaining = self.sessions.len() + usize::from(self.db.is_some());
            Ok((
                Json::Obj(vec![
                    ("closed".into(), Json::Str(target)),
                    ("current".into(), Json::Str(self.current_session.clone())),
                    ("sessions_remaining".into(), Json::UInt(remaining as u64)),
                ]),
                None,
            ))
        } else {
            Err((
                -32602,
                format!("unknown session '{target}': not loaded"),
            ))
        }
    }

    fn tool_history(&mut self, redo: bool) -> Result<(Json, Option<String>), (i64, String)> {
        if self.db.is_none() {
            return Err((
                -32001,
                "no database loaded: call dc_load first".to_string(),
            ));
        }
        let entry = if redo {
            self.redo.pop()
        } else {
            self.undo.pop()
        };
        let Some(entry) = entry else {
            return Err((
                -32602,
                format!("nothing to {}", if redo { "redo" } else { "undo" }),
            ));
        };
        let mut details = {
            let db = self.db.as_mut().expect("checked above");
            apply_history_entry(db, &entry, !redo)
        };
        match &mut details {
            Ok(details) => {
                if redo {
                    self.undo.push(entry);
                    if self.undo.len() > MAX_UNDO_ENTRIES {
                        let excess = self.undo.len() - MAX_UNDO_ENTRIES;
                        self.undo.drain(0..excess);
                    }
                } else {
                    self.redo.push(entry);
                }
                let pairs = match details {
                    Json::Obj(pairs) => pairs,
                    _ => unreachable!("apply_history_entry returns object"),
                };
                let mut out = vec![
                    (
                        "action".into(),
                        Json::Str(entry.action_name().into()),
                    ),
                    ("session".into(), Json::Str(self.current_session.clone())),
                    ("undo_depth".into(), Json::UInt(self.undo.len() as u64)),
                    ("redo_depth".into(), Json::UInt(self.redo.len() as u64)),
                ];
                out.append(pairs);
                Ok((Json::Obj(out), None))
            }
            Err(err) => {
                if redo {
                    self.redo.push(entry);
                } else {
                    self.undo.push(entry);
                }
                let _ = details;
                Err(err)
            }
        }
    }
    fn tool_load(&mut self, args: &Json) -> Result<(Json, Option<String>), (i64, String)> {
        let path = args
            .get("path")
            .and_then(Json::as_str)
            .ok_or((-32602, "dc_load: missing string 'path'".to_string()))?
            .to_string();
        let session = arg_opt_string(args, "session")?;
        let isa = args.get("isa").and_then(Json::as_str).map(str::to_string);
        let format = args
            .get("format")
            .and_then(Json::as_str)
            .map(str::to_string);
        self.notify_progress(1, 2, &format!("loading {path}"));
        self.notify_log("info", &format!("dc_load: loading {path}"));
        let (db, state) = load_database_for_mcp(&path, isa.as_deref(), format.as_deref())
            .map_err(|e| (-32603, format!("dc_load: {e}")))?;
        let target_id = session.unwrap_or_else(|| self.current_session.clone());
        if target_id != self.current_session {
            if self.db.is_some() {
                let old_id = self.current_session.clone();
                let old = self.take_current_state();
                self.sessions.insert(old_id, old);
            } else {
                self.loaded_path = None;
                self.loaded_state = None;
                self.undo.clear();
                self.redo.clear();
            }
            self.sessions.remove(&target_id);
            self.current_session = target_id;
        }
        self.undo.clear();
        self.redo.clear();
        self.loaded_path = Some(path.clone());
        self.loaded_state = state;
        self.db = Some(db);
        let summary = load_summary_json(
            self.db.as_ref().expect("loaded above"),
            &path,
            &self.current_session,
        );
        self.notify_progress(2, 2, "loaded");
        self.notify_log(
            "info",
            &format!(
                "dc_load: loaded {path} into session '{}': {} function(s), {} segment(s)",
                self.current_session,
                self.db.as_ref().map(|d| d.functions.len()).unwrap_or(0),
                self.db.as_ref().map(|d| d.segments.len()).unwrap_or(0),
            ),
        );
        Ok((summary, None))
    }

    /// Stdio loop: one request per line, responses on stdout, clean
    /// exit on EOF. Diagnostics go to stderr only.
    pub fn serve_stdio(&mut self) {
        let stdin = std::io::stdin();
        let mut stdin_lock = stdin.lock();
        let mut stdout = std::io::stdout();
        loop {
            let mut line = String::new();
            let limit = (MAX_MCP_LINE_BYTES + 2) as u64;
            match (&mut stdin_lock).take(limit).read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let oversized = line.trim_end_matches(|c| c == '\n' || c == '\r').len()
                        > MAX_MCP_LINE_BYTES;
                    if oversized {
                        if !line.ends_with('\n') {
                            loop {
                                let mut discard = String::new();
                                match stdin_lock.read_line(&mut discard) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) if discard.ends_with('\n') => break,
                                    Ok(_) => {}
                                }
                            }
                        }
                        let response = error_response(
                            Json::Null,
                            -32700,
                            &format!("parse error: line exceeds {MAX_MCP_LINE_BYTES} bytes"),
                        );
                        if writeln!(stdout, "{response}").is_err() {
                            break;
                        }
                        let _ = stdout.flush();
                        continue;
                    }
                    let response = self.handle_line(&line);
                    let notifications = self.drain_notifications();
                    let mut failed = false;
                    for notification in notifications {
                        if writeln!(stdout, "{notification}").is_err() {
                            failed = true;
                            break;
                        }
                    }
                    if !failed {
                        if let Some(response) = response {
                            if writeln!(stdout, "{response}").is_err() {
                                failed = true;
                            }
                        }
                    }
                    let _ = stdout.flush();
                    if failed {
                        break;
                    }
                }
                Err(e) => {
                    eprintln!("[mcp] stdin error: {e}");
                    break;
                }
            }
        }
    }

    /// Bind `addr` and serve JSON-RPC 2.0 over HTTP/1.1 (`POST /mcp`)
    /// until the listener fails. Blocks the caller.
    pub fn serve_http(&mut self, addr: &str) -> Result<(), String> {
        let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
        let local = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| addr.to_string());
        eprintln!("[mcp] HTTP server listening on http://{local}/mcp");
        self.serve_http_listener(listener)
    }

    /// Serve connections accepted by `listener`, one request per
    /// connection in accept order.
    pub fn serve_http_listener(&mut self, listener: TcpListener) -> Result<(), String> {
        loop {
            match listener.accept() {
                Ok((stream, _peer)) => self.serve_http_connection(stream),
                Err(e) => return Err(format!("accept: {e}")),
            }
        }
    }

    /// Handle one HTTP/1.1 connection carrying a single JSON-RPC POST.
    /// Times out slow clients and bounds headers and body size.
    pub fn serve_http_connection(&mut self, mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = find_header_end(&raw) {
                break pos;
            }
            if raw.len() > MAX_HTTP_HEADER_BYTES {
                write_http_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "application/json",
                    &error_response(
                        Json::Null,
                        -32700,
                        "request headers exceed size limit",
                    ),
                );
                return;
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        };
        if header_end > MAX_HTTP_HEADER_BYTES {
            write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "application/json",
                &error_response(
                    Json::Null,
                    -32700,
                    "request headers exceed size limit",
                ),
            );
            return;
        }
        let header_bytes = &raw[..header_end.0];
        let leftover = raw[header_end.1..].to_vec();
        let header_text = match std::str::from_utf8(header_bytes) {
            Ok(s) => s,
            Err(_) => {
                write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain",
                    "invalid header encoding",
                );
                return;
            }
        };
        let mut lines = header_text.split('\n').map(|l| l.trim_end_matches('\r'));
        let Some(request_line) = lines.next() else {
            write_http_response(&mut stream, "400 Bad Request", "text/plain", "missing request line");
            return;
        };
        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                "malformed HTTP request line",
            );
            return;
        }
        let method = parts[0];
        let target = parts[1];
        let path = target.split('?').next().unwrap_or(target);
        let mut content_length: Option<usize> = None;
        let mut content_type = String::new();
        let mut transfer_encoding = String::new();
        let mut bad_length = false;
        for line in lines {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "content-length" => match value.parse::<usize>() {
                    Ok(len) => {
                        if content_length.is_some_and(|prev| prev != len) {
                            bad_length = true;
                        }
                        content_length = Some(len);
                    }
                    Err(_) => bad_length = true,
                },
                "content-type" => content_type = value.to_ascii_lowercase(),
                "transfer-encoding" => transfer_encoding = value.to_ascii_lowercase(),
                _ => {}
            }
        }
        if method != "POST" {
            write_http_allow(&mut stream, "405 Method Not Allowed", "POST");
            return;
        }
        if path != "/mcp" {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain",
                "not found (use POST /mcp)",
            );
            return;
        }
        if !transfer_encoding.is_empty() {
            write_http_response(
                &mut stream,
                "501 Not Implemented",
                "application/json",
                &error_response(
                    Json::Null,
                    -32600,
                    "Transfer-Encoding is not supported; send Content-Length",
                ),
            );
            return;
        }
        if bad_length {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                &error_response(Json::Null, -32700, "invalid Content-Length"),
            );
            return;
        }
        let Some(content_length) = content_length else {
            write_http_response(
                &mut stream,
                "411 Length Required",
                "application/json",
                &error_response(Json::Null, -32700, "missing Content-Length"),
            );
            return;
        };
        if content_length > MAX_HTTP_BODY_BYTES {
            write_http_response(
                &mut stream,
                "413 Payload Too Large",
                "application/json",
                &error_response(
                    Json::Null,
                    -32700,
                    &format!("request body exceeds {MAX_HTTP_BODY_BYTES} bytes"),
                ),
            );
            return;
        }
        if !content_type
            .split(';')
            .next()
            .map(|t| t.trim() == "application/json")
            .unwrap_or(false)
        {
            write_http_response(
                &mut stream,
                "415 Unsupported Media Type",
                "application/json",
                &error_response(Json::Null, -32600, "Content-Type must be application/json"),
            );
            return;
        }
        let mut body = leftover;
        if body.len() > content_length {
            body.truncate(content_length);
        }
        while body.len() < content_length {
            let need = content_length - body.len();
            let mut chunk = vec![0u8; need.min(4096)];
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => {
                    write_http_response(
                        &mut stream,
                        "408 Request Timeout",
                        "text/plain",
                        "incomplete request body",
                    );
                    return;
                }
                Ok(n) => body.extend_from_slice(&chunk[..n]),
            }
        }
        let body_text = match std::str::from_utf8(&body) {
            Ok(s) => s,
            Err(_) => {
                write_http_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &error_response(Json::Null, -32700, "parse error: invalid UTF-8"),
                );
                return;
            }
        };
        let trimmed = body_text.trim();
        let parsed = match JsonParser::parse(trimmed) {
            Ok(v) => v,
            Err(e) => {
                write_http_response(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &error_response(Json::Null, -32700, &format!("parse error: {e}")),
                );
                return;
            }
        };
        let (status, response_body) = match parsed {
            Json::Arr(items) => {
                if items.is_empty() {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &error_response(Json::Null, -32600, "invalid request: empty batch"),
                    );
                    return;
                }
                let mut notifications = Vec::new();
                let mut responses = Vec::new();
                for item in &items {
                    let line = item.to_string_compact();
                    let response = self.handle_line(&line);
                    notifications.extend(self.drain_notifications());
                    if let Some(response) = response {
                        responses.push(response);
                    }
                }
                if responses.is_empty() && notifications.is_empty() {
                    ("202 Accepted", None)
                } else if notifications.is_empty() {
                    let body = format!("[{}]", responses.join(","));
                    ("200 OK", Some(body))
                } else {
                    let mut combined = notifications;
                    combined.extend(responses);
                    let body = format!("[{}]", combined.join(","));
                    ("200 OK", Some(body))
                }
            }
            other => {
                let line = other.to_string_compact();
                let response = self.handle_line(&line);
                let notifications = self.drain_notifications();
                match (response, notifications.is_empty()) {
                    (None, true) => ("202 Accepted", None),
                    (None, false) => {
                        let body = format!("[{}]", notifications.join(","));
                        ("200 OK", Some(body))
                    }
                    (Some(response), true) => ("200 OK", Some(response)),
                    (Some(response), false) => {
                        let mut combined = notifications;
                        combined.push(response);
                        let body = format!("[{}]", combined.join(","));
                        ("200 OK", Some(body))
                    }
                }
            }
        };
        match response_body {
            Some(body) => write_http_response(&mut stream, status, "application/json", &body),
            None => write_http_empty(&mut stream, status),
        }
    }
}

/// Convenience wrapper for embedders holding `&mut McpServer`.
pub fn handle_line(server: &mut McpServer, line: &str) -> Option<String> {
    server.handle_line(line)
}

fn success_response(id: Json, result: Json) -> String {
    Json::Obj(vec![
        ("jsonrpc".into(), Json::Str("2.0".into())),
        ("id".into(), id),
        ("result".into(), result),
    ])
    .to_string_compact()
}

fn error_response(id: Json, code: i64, message: &str) -> String {
    Json::Obj(vec![
        ("jsonrpc".into(), Json::Str("2.0".into())),
        ("id".into(), id),
        (
            "error".into(),
            Json::Obj(vec![
                ("code".into(), Json::Int(code)),
                ("message".into(), Json::Str(message.into())),
            ]),
        ),
    ])
    .to_string_compact()
}

fn load_database_for_mcp(
    path: &str,
    isa: Option<&str>,
    format: Option<&str>,
) -> Result<(Database, Option<crate::project::ProjectState>), String> {
    let p = PathBuf::from(path);
    if p.extension().and_then(|e| e.to_str()) == Some("dcproj") {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let (mut db, state) = crate::project::load(&text)?;
        if isa.is_some() || format.is_some() {
            // Mirrors the CLI's note_project_override: forcing flags
            // are ignored for project files, not an error.
            db.load_messages
                .push("[override] --isa/--format ignored for project files".to_string());
        }
        return Ok((db, Some(state)));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    Ok((
        crate::formats::load_with(&bytes, Some(p), isa, format)?,
        None,
    ))
}

fn addr_json(addr: u64) -> Json {
    Json::Str(format!("0x{addr:x}"))
}

fn function_json(func: &crate::model::Function, _detailed: bool) -> Json {
    Json::Obj(vec![
        ("addr".into(), addr_json(func.addr)),
        ("end".into(), addr_json(func.end)),
        ("name".into(), Json::Str(func.name.clone())),
        ("size".into(), Json::UInt(func.size())),
        ("prototype".into(), Json::Str(func.prototype.clone())),
        (
            "instruction_count".into(),
            Json::UInt(func.instructions.len() as u64),
        ),
    ])
}

fn list_functions_json(db: &Database, args: &Json) -> Json {
    let offset = arg_usize(args, "offset").unwrap_or(0);
    let limit = arg_usize(args, "limit").unwrap_or(100).min(1000);
    let mut fns: Vec<&crate::model::Function> = db.functions.iter().collect();
    fns.sort_by_key(|f| f.addr);
    let total = fns.len();
    let functions: Vec<Json> = fns
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|f| function_json(f, false))
        .collect();
    Json::Obj(vec![
        ("total".into(), Json::UInt(total as u64)),
        ("offset".into(), Json::UInt(offset as u64)),
        ("limit".into(), Json::UInt(limit as u64)),
        ("functions".into(), Json::Arr(functions)),
    ])
}

fn disassemble_json(db: &Database, addr: u64, count: usize) -> Result<Json, (i64, String)> {
    let idx = db
        .function_index_at(addr)
        .ok_or_else(|| (-32602, format!("no function contains address 0x{addr:x}")))?;
    let func = &db.functions[idx];
    // First instruction at or after the requested address.
    let start = func
        .instructions
        .partition_point(|ins| ins.addr < addr)
        .min(func.instructions.len());
    let instructions: Vec<Json> = func
        .instructions
        .iter()
        .skip(start)
        .take(count)
        .map(|ins| {
            Json::Obj(vec![
                ("addr".into(), addr_json(ins.addr)),
                ("bytes".into(), Json::Str(ins.bytes_hex())),
                ("text".into(), Json::Str(ins.text())),
                (
                    "comment".into(),
                    ins.comment.clone().map(Json::Str).unwrap_or(Json::Null),
                ),
            ])
        })
        .collect();
    Ok(Json::Obj(vec![
        ("addr".into(), addr_json(addr)),
        ("function".into(), Json::Str(func.name.clone())),
        ("function_addr".into(), addr_json(func.addr)),
        ("count".into(), Json::UInt(instructions.len() as u64)),
        ("instructions".into(), Json::Arr(instructions)),
    ]))
}

fn segments_json(db: &Database) -> Json {
    let segments: Vec<Json> = db
        .segments
        .iter()
        .map(|s| {
            Json::Obj(vec![
                ("name".into(), Json::Str(s.name.clone())),
                ("addr".into(), addr_json(s.addr)),
                ("end".into(), addr_json(s.end())),
                ("size".into(), Json::UInt(s.data.len() as u64)),
                ("file_offset".into(), Json::UInt(s.file_offset)),
                ("executable".into(), Json::Bool(s.executable)),
                ("writable".into(), Json::Bool(s.writable)),
            ])
        })
        .collect();
    Json::Obj(vec![("segments".into(), Json::Arr(segments))])
}

fn load_summary_json(db: &Database, path: &str) -> Json {
    let segments = segments_json(db)
        .get("segments")
        .cloned()
        .unwrap_or(Json::Arr(vec![]));
    let mut fns: Vec<&crate::model::Function> = db.functions.iter().collect();
    fns.sort_by_key(|f| f.addr);
    let function_count = fns.len();
    let functions: Vec<Json> = fns
        .into_iter()
        .take(1000)
        .map(|f| function_json(f, false))
        .collect();
    Json::Obj(vec![
        ("path".into(), Json::Str(path.into())),
        ("title".into(), Json::Str(db.title.clone())),
        ("arch".into(), Json::Str(db.arch.clone())),
        ("isa".into(), Json::Str(db.isa.clone())),
        ("format".into(), Json::Str(db.format.clone())),
        ("entry".into(), addr_json(db.entry)),
        ("segments".into(), segments),
        ("segment_count".into(), Json::UInt(db.segments.len() as u64)),
        ("function_count".into(), Json::UInt(function_count as u64)),
        ("functions".into(), Json::Arr(functions)),
        (
            "messages".into(),
            Json::Arr(
                db.load_messages
                    .iter()
                    .map(|m| Json::Str(m.clone()))
                    .collect(),
            ),
        ),
    ])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SearchHit {
    pub addr: u64,
    pub segment: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SearchOutcome {
    pub hits: Vec<SearchHit>,
    pub truncated: bool,
}

/// Search segment bytes for a hex/wildcard `pattern`, capped at `limit`
/// matches. Shared by `dc_search_bytes` and the GUI Find-bytes dialog so
/// pattern syntax and match order stay identical.
pub(crate) fn search_db_bytes(
    db: &Database,
    pattern: &str,
    limit: usize,
) -> Result<SearchOutcome, String> {
    let needle = parse_byte_pattern(pattern).map_err(|(_, msg)| msg)?;
    let mut hits = Vec::new();
    let mut truncated = false;
    'outer: for seg in &db.segments {
        if needle.len() > seg.data.len() {
            continue;
        }
        for off in 0..=(seg.data.len() - needle.len()) {
            if needle.iter().enumerate().all(|(i, want)| match want {
                None => true,
                Some(b) => *b == seg.data[off + i],
            }) {
                if hits.len() >= limit {
                    truncated = true;
                    break 'outer;
                }
                hits.push(SearchHit {
                    addr: seg.addr + off as u64,
                    segment: seg.name.clone(),
                });
            }
        }
    }
    Ok(SearchOutcome { hits, truncated })
}

fn search_bytes_json(db: &Database, pattern: &str, limit: usize) -> Result<Json, (i64, String)> {
    let outcome = search_db_bytes(db, pattern, limit).map_err(|msg| (-32602, msg))?;
    let matches: Vec<Json> = outcome
        .hits
        .iter()
        .map(|hit| {
            Json::Obj(vec![
                ("addr".into(), addr_json(hit.addr)),
                ("segment".into(), Json::Str(hit.segment.clone())),
            ])
        })
        .collect();
    Ok(Json::Obj(vec![
        ("pattern".into(), Json::Str(pattern.into())),
        ("count".into(), Json::UInt(matches.len() as u64)),
        ("truncated".into(), Json::Bool(outcome.truncated)),
        ("matches".into(), Json::Arr(matches)),
    ]))
}

/// Parse `"48 8B ?? 05"` (space/comma separated) or contiguous
/// `"488B??05"`. `??` (or a lone `?`) is a wildcard.
fn parse_byte_pattern(pattern: &str) -> Result<Vec<Option<u8>>, (i64, String)> {
    let err = |msg: &str| (-32602, format!("dc_search_bytes: {msg}"));
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(err("empty pattern"));
    }
    let mut out: Vec<Option<u8>> = Vec::new();
    if trimmed.contains(|c: char| c == ' ' || c == ',') {
        for token in trimmed.split(|c: char| c == ' ' || c == ',' || c == '\t') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if token == "?" || token == "??" {
                out.push(None);
            } else if token.len() <= 2 {
                let v = u8::from_str_radix(token, 16)
                    .map_err(|_| err(&format!("bad byte '{token}'")))?;
                out.push(Some(v));
            } else {
                // A longer token inside a separated pattern: treat
                // each pair as a byte.
                out.extend(
                    parse_contiguous(token)
                        .map_err(|m| (-32602, format!("dc_search_bytes: {m}")))?,
                );
            }
        }
    } else {
        out = parse_contiguous(trimmed).map_err(|m| (-32602, format!("dc_search_bytes: {m}")))?;
    }
    if out.is_empty() {
        return Err(err("empty pattern"));
    }
    if out.len() > MAX_PATTERN_BYTES {
        return Err(err(&format!("pattern exceeds {MAX_PATTERN_BYTES} bytes")));
    }
    Ok(out)
}

fn parse_contiguous(token: &str) -> Result<Vec<Option<u8>>, String> {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() / 2 > MAX_PATTERN_BYTES {
        return Err(format!("pattern exceeds {MAX_PATTERN_BYTES} bytes"));
    }
    if chars.len() % 2 != 0 {
        return Err(format!("odd-length hex pattern '{token}'"));
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let pair: String = chars[i..i + 2].iter().collect();
        if pair == "??" {
            out.push(None);
        } else {
            let v = u8::from_str_radix(&pair, 16).map_err(|_| format!("bad byte '{pair}'"))?;
            out.push(Some(v));
        }
        i += 2;
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PatchOutcome {
    pub segment: String,
    pub changed: bool,
    pub hex: String,
}

/// Patch raw segment bytes in place after the same bounds checks as
/// `dc_patch_bytes`; shared with the GUI Patch-bytes dialog.
pub(crate) fn patch_db_bytes(
    db: &mut Database,
    addr: u64,
    bytes: &[u8],
) -> Result<PatchOutcome, (i64, String)> {
    if bytes.is_empty() {
        return Err((-32602, "dc_patch_bytes: empty hex_bytes".to_string()));
    }
    let Some(seg) = db.segments.iter_mut().find(|seg| seg.contains(addr)) else {
        return Err((-32602, format!("no segment contains address 0x{addr:x}")));
    };
    let off = (addr - seg.addr) as usize;
    if seg.data.len().saturating_sub(off) < bytes.len() {
        return Err((
            -32602,
            format!(
                "patch of {} bytes at 0x{addr:x} exceeds segment '{}' end 0x{:x}",
                bytes.len(),
                seg.name,
                seg.end()
            ),
        ));
    }
    let changed = seg.data[off..off + bytes.len()] != bytes[..];
    seg.data[off..off + bytes.len()].copy_from_slice(bytes);
    let hex: String = seg.data[off..off + bytes.len()]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    Ok(PatchOutcome {
        segment: seg.name.clone(),
        changed,
        hex,
    })
}

/// Parse hex bytes for `dc_patch_bytes`: contiguous `"909090"` or
/// separated `"90 90 90"` (spaces, commas, tabs; optional `0x` prefix).
pub(crate) fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, (i64, String)> {
    let err = |msg: &str| (-32602, format!("dc_patch_bytes: {msg}"));
    let trimmed = text.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let separated = body.contains(|c: char| c == ' ' || c == ',' || c == '\t');
    let tokens: Vec<&str> = if separated {
        body.split(|c: char| c == ' ' || c == ',' || c == '\t')
            .filter(|t| !t.is_empty())
            .collect()
    } else {
        vec![body]
    };
    if tokens.is_empty() {
        return Err(err("empty hex_bytes"));
    }
    let mut out = Vec::new();
    for token in tokens {
        let part = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        if part.len() % 2 != 0 {
            return Err(err(&format!("odd-length hex byte '{token}'")));
        }
        for pair in part.as_bytes().chunks(2) {
            let s = std::str::from_utf8(pair).map_err(|_| err("non-ASCII hex byte"))?;
            let b = u8::from_str_radix(s, 16).map_err(|_| err(&format!("bad hex byte '{s}'")))?;
            out.push(b);
        }
    }
    if out.is_empty() {
        return Err(err("empty hex_bytes"));
    }
    if out.len() > MAX_PATCH_BYTES {
        return Err(err(&format!("hex_bytes exceeds {MAX_PATCH_BYTES} bytes")));
    }
    Ok(out)
}

fn derived_xref(db: &Database, frm: u64, to: u64, ty: u64) -> bool {
    db.functions
        .iter()
        .flat_map(|f| &f.instructions)
        .any(|ins| {
            ins.addr == frm
                && ((ins.target == Some(to) && code_xref_type(ins.kind) == ty)
                    || (ins.rip_target == Some(to) && ty == XREF_DATA_READ))
        })
}

fn code_xref_type(kind: crate::model::InstrKind) -> u64 {
    match kind {
        crate::model::InstrKind::Call => XREF_CODE_CALL,
        crate::model::InstrKind::Jump => XREF_CODE_JUMP,
        crate::model::InstrKind::CondJump => XREF_CODE_COND_JUMP,
        _ => XREF_CODE_FLOW,
    }
}

fn known_backend(id: &str) -> bool {
    id == "delphi" || backend_ids().iter().any(|known| *known == id)
}

fn backend_ids() -> Vec<&'static str> {
    crate::decompilers::all().iter().map(|b| b.id()).collect()
}

fn backends_json() -> Json {
    let backends: Vec<Json> = crate::decompilers::all()
        .iter()
        .map(|b| {
            Json::Obj(vec![
                ("id".into(), Json::Str(b.id().into())),
                ("name".into(), Json::Str(b.name().into())),
            ])
        })
        .collect();
    Json::Obj(vec![("backends".into(), Json::Arr(backends))])
}

fn arg_addr(args: &Json, key: &str) -> Result<u64, (i64, String)> {
    args.get(key).and_then(Json::as_addr).ok_or_else(|| {
        (
            -32602,
            format!("missing or invalid '{key}' address (int, decimal or 0x hex string)"),
        )
    })
}

fn arg_usize(args: &Json, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(Json::as_u64)
        .map(|v| usize::try_from(v).unwrap_or(usize::MAX))
}

fn arg_opt_u64(args: &Json, key: &str) -> Result<Option<u64>, (i64, String)> {
    match args.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            (
                -32602,
                format!("invalid '{key}' (expected unsigned integer)"),
            )
        }),
    }
}

// ---------------------------------------------------------------- tools/list

fn schema_obj(props: Vec<(&str, Json)>, required: &[&str]) -> Json {
    Json::Obj(vec![
        ("type".into(), Json::Str("object".into())),
        (
            "properties".into(),
            Json::Obj(props.into_iter().map(|(k, v)| (k.into(), v)).collect()),
        ),
        (
            "required".into(),
            Json::Arr(required.iter().map(|r| Json::Str((*r).into())).collect()),
        ),
    ])
}

fn str_schema(desc: &str) -> Json {
    Json::Obj(vec![
        ("type".into(), Json::Str("string".into())),
        ("description".into(), Json::Str(desc.into())),
    ])
}

fn addr_schema() -> Json {
    Json::Obj(vec![
        (
            "type".into(),
            Json::Arr(vec![
                Json::Str("integer".into()),
                Json::Str("string".into()),
            ]),
        ),
        (
            "description".into(),
            Json::Str("Address: JSON integer, decimal string, or 0x hex string".into()),
        ),
    ])
}

fn int_schema(desc: &str) -> Json {
    Json::Obj(vec![
        ("type".into(), Json::Str("integer".into())),
        ("description".into(), Json::Str(desc.into())),
    ])
}

fn bool_schema(desc: &str) -> Json {
    Json::Obj(vec![
        ("type".into(), Json::Str("boolean".into())),
        ("description".into(), Json::Str(desc.into())),
    ])
}

fn tool_def(name: &str, desc: &str, schema: Json) -> Json {
    Json::Obj(vec![
        ("name".into(), Json::Str(name.into())),
        ("description".into(), Json::Str(desc.into())),
        ("inputSchema".into(), schema),
    ])
}

fn tools_list() -> Json {
    Json::Arr(vec![
        tool_def(
            "dc_load",
            "Load a binary/project file into the server (one database per process; replaces any previous load). Returns a summary: arch/isa/format/entry, segments, functions and load messages.",
            schema_obj(
                vec![
                    ("path", str_schema("Path to the file to load")),
                    (
                        "isa",
                        str_schema(
                            "Optional ISA registry id to force (e.g. x86_64, aarch64, rv64)",
                        ),
                    ),
                    (
                        "format",
                        str_schema(
                            "Optional format registry id to force (e.g. elf, pe, macho, raw)",
                        ),
                    ),
                ],
                &["path"],
            ),
        ),
        tool_def(
            "dc_list_functions",
            "List functions sorted by address.",
            schema_obj(
                vec![
                    ("offset", int_schema("Skip this many functions (default 0)")),
                    (
                        "limit",
                        int_schema("Maximum functions to return (default 100, max 1000)"),
                    ),
                ],
                &[],
            ),
        ),
        tool_def(
            "dc_get_function",
            "Get one function containing the address (start/end/name/size/prototype/instruction count).",
            schema_obj(vec![("addr", addr_schema())], &["addr"]),
        ),
        tool_def(
            "dc_disassemble",
            "Disassemble from an address inside a function (listing instructions with byte hex and comments).",
            schema_obj(
                vec![
                    ("addr", addr_schema()),
                    (
                        "count",
                        int_schema("Maximum instructions (default 100, max 1000)"),
                    ),
                ],
                &["addr"],
            ),
        ),
        tool_def(
            "dc_decompile",
            "Decompile the function containing the address. Returns pseudocode as plain text plus structured lines.",
            schema_obj(
                vec![
                    ("addr", addr_schema()),
                    (
                        "backend",
                        str_schema("Decompiler backend id (default hexrays; see dc_list_backends)"),
                    ),
                ],
                &["addr"],
            ),
        ),
        tool_def(
            "dc_read_bytes",
            "Read raw bytes at an address. Returns contiguous uppercase hex.",
            schema_obj(
                vec![
                    ("addr", addr_schema()),
                    ("len", int_schema("Number of bytes (default 16, max 65536)")),
                ],
                &["addr"],
            ),
        ),
        tool_def(
            "dc_patch_bytes",
            "Patch raw segment bytes in place (mirrors IDC PatchByte/PatchWord/PatchDword/PatchQword and Python patch_bytes). hex_bytes is contiguous or space/comma separated hex, with an optional 0x prefix. Returns count, changed, segment and the resulting hex. Errors with -32602 if the address or byte range is outside any segment or the hex is invalid. Persist with dc_save_project.",
            schema_obj(
                vec![
                    ("addr", addr_schema()),
                    (
                        "hex_bytes",
                        str_schema("Hex bytes to write (e.g. \"909090\" or \"90 90 90\")"),
                    ),
                ],
                &["addr", "hex_bytes"],
            ),
        ),
        tool_def(
            "dc_search_bytes",
            "Search segment bytes for a hex pattern; ?? is a wildcard byte. Pattern may be space-separated (\"48 8B ??\") or contiguous (\"488B??\").",
            schema_obj(
                vec![
                    ("pattern", str_schema("Hex byte pattern, ?? = wildcard")),
                    (
                        "limit",
                        int_schema("Maximum matches (default 100, max 1000)"),
                    ),
                ],
                &["pattern"],
            ),
        ),
        tool_def(
            "dc_list_segments",
            "List loaded segments (name, address range, size, flags).",
            schema_obj(vec![], &[]),
        ),
        tool_def(
            "dc_rename",
            "Rename the function starting at the address, or record a data-symbol name there. Renames persist with dc_save_project.",
            schema_obj(
                vec![("addr", addr_schema()), ("name", str_schema("New name"))],
                &["addr", "name"],
            ),
        ),
        tool_def(
            "dc_set_comment",
            "Set the listing comment on the instruction at the address. Persist with dc_save_project.",
            schema_obj(
                vec![
                    ("addr", addr_schema()),
                    ("comment", str_schema("Comment text")),
                ],
                &["addr", "comment"],
            ),
        ),
        tool_def(
            "dc_add_xref",
            "Add a script cross-reference (Database.extra_xrefs, matching Python add_cref). ty defaults to 20 (fl_F); 1..=5 are data refs, so iscode defaults from ty unless given. Returns added=false when the xref is already present or derived from an instruction. Persist with dc_save_project.",
            schema_obj(
                vec![
                    ("frm", addr_schema()),
                    ("to", addr_schema()),
                    ("ty", int_schema("IDA fl_/dr_ xref type (default 20)")),
                    (
                        "iscode",
                        bool_schema("Code xref flag (default derived from ty)"),
                    ),
                ],
                &["frm", "to"],
            ),
        ),
        tool_def(
            "dc_del_xref",
            "Remove script cross-references from Database.extra_xrefs (matching Python del_cref). With ty given, removes that exact (frm, to, ty); without ty, removes all extra xrefs from frm to to. Returns the number removed. Persist with dc_save_project.",
            schema_obj(
                vec![
                    ("frm", addr_schema()),
                    ("to", addr_schema()),
                    ("ty", int_schema("Optional IDA fl_/dr_ xref type")),
                ],
                &["frm", "to"],
            ),
        ),
        tool_def(
            "dc_list_backends",
            "List decompiler backends (id and name). Does not require a loaded database.",
            schema_obj(vec![], &[]),
        ),
        tool_def(
            "dc_save_project",
            "Save the current database (including renames/comments) as a .dcproj project file.",
            schema_obj(vec![("path", str_schema("Output .dcproj path"))], &["path"]),
        ),
    ])
}
