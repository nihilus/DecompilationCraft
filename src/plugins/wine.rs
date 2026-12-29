//! Wine-shim host for native Windows IDA plugin DLLs, mirroring
//! HexCraft's `wine_xtension` bridge for X-Tension DLLs: a Windows shim
//! executable (`tools/wine-ida-shim`, built as `ida64.exe` for EA64
//! plugins and `ida.exe` for EA32 ones - selected by the plugin's
//! import DLL name - so plugin imports bind to its exported
//! IDA-API subset) loads the plugin under
//! Wine on Linux/macOS (natively on Windows) and forwards lifecycle
//! calls over a line protocol on stdin/stdout.
//!
//! Protocol (shim -> host lines):
//!   `ready\t<flags>\t<version>\t<wanted_name>`
//!   `log <text>`            (plugin msg()/warning() calls)
//!   `names-ok <n>`
//!   `init-result <rc>`
//!   `ran`
//!   `decompile-lines` ... lines ... `decompile-done`
//!   `termed`
//!   `error <text>`
//!   `api get_bytes <eahex> <len>` / `api ask_yn <def>` / `api ask_str` /
//!   `api get_cmt <eahex>` / `api set_name <eahex> <name...>` /
//!   `api set_func_name <eahex> <name...>` /
//!   `api set_cmt <eahex> <repeat> <text...>` (pending renames/comments
//!   drained by the host) / `api insn_len <eahex>` /
//!   `api next_head <eahex> 1` / `api prev_head <eahex> 1` /
//!   `api insn_text <eahex>` / `api operand_value <eahex> <op>` /
//!   `api operand_type <eahex> <op>` / `api get_flags <eahex>` /
//!   `api search_bytes <eahex> <hexbytes>` /
//!   `api search_bytes_mask <eahex> <hexbytes> <maskhex> <starthex>
//!   <endhex>` / `api del_items <eahex> <flagsdec>` /
//!   `api patch_bytes <eahex> <hexbytes>` (mutates the snapshot and
//!   queues the patch, drained by the host) /
//!   `api decompile_text <eahex>`
//!   (answered `ok <n>` + n raw lines) / `api microcode <eahex>`
//!   (answered `ok <n> [<func_ea_hex>]` + n BLOCK/INSN wire lines,
//!   see `PluginContext::microcode`) / `api jumpto <eahex>` /
//!   `api get_func_attr <eahex> <attr>` /
//!   `api generic <funcname> <a1hex> <a2dec>` (answered
//!   `ok <dec> [<string>]` from the seeded segments/functions/heads;
//!   see `generic_reply`) /
//!   `api mutate <funcname> <a1hex> <a2dec> <a3hex> [<text>]`
//!   (recorded in `pending_mutations`, drained by `take_mutations`;
//!   clear semantics applied to the session tables, see
//!   `mutate_reply`). All answered immediately, never collected.
//! Host -> shim: `cursor <eahex>`, `dbinfo ...`, `phid <plfm>` (the
//! IDA `PLFM_*` processor id seeded into `PH.id` in the shim, see
//! `plfm_id_for_ctx`), `seg ...` per segment,
//! `xref ...` per xref, `func ...` per function, then `names <n>` +
//! `<addrhex> <name>` lines, `init`, `run <arg>`,
//! `decompile <func>` + lines + `.`, `term`, `quit`.

use super::{HexRaysPlugin, HookOutcome, IdaPlugin, PluginContext, PluginDecision};
use crate::model::PseudoLine;
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::Duration;

const BADADDR: u64 = u64::MAX;

/// Seeded database view and applied-mutation state behind a Wine
/// plugin session. Pure enough to construct in tests and to drive
/// `generic_reply` / `mutate_reply` without a live Wine child.
#[derive(Default, Clone, Debug)]
pub struct ShimState {
    pub memory: Vec<(u64, Vec<u8>)>,
    pub comments: std::collections::HashMap<u64, String>,
    /// addr -> (len, mnemonic, operands), plus the sorted addr list
    /// for next/prev_head.
    pub heads: std::collections::HashMap<u64, (u32, String, String)>,
    pub head_addrs: Vec<u64>,
    /// func addr -> pseudocode (plain lines joined with `\n`), plus
    /// the sorted addr list for containing-function lookup.
    pub pseudocode: std::collections::HashMap<u64, String>,
    pub pseudo_addrs: Vec<u64>,
    /// func addr -> microcode wire text (see
    /// `PluginContext::microcode` in mod.rs), for the
    /// `api microcode` verb; sorted addr list mirrors
    /// `pseudo_addrs` for containing-function lookup.
    pub microcode: std::collections::HashMap<u64, String>,
    pub microcode_addrs: Vec<u64>,
    pub func_ranges: Vec<(u64, u64, String)>,
    /// (start, end, perm, name) segments, for `generic` seg queries.
    pub segments: Vec<(u64, u64, u32, String)>,
    /// addr -> symbol name (functions + imports), for `generic`
    /// name queries.
    pub names: std::collections::HashMap<u64, String>,
    /// Seeded `dbinfo` 64-bitness, for `generic` bitness queries.
    pub is64: bool,
    /// Seeded `dbinfo` endianness and ea bounds/entry, for `generic`
    /// `inf_*` queries.
    pub is_be: bool,
    pub min_ea: u64,
    pub max_ea: u64,
    pub entry_ea: u64,
    /// Seeded xrefs (from, to, type), for `generic` xref queries and
    /// `api mutate` add/del xref application.
    pub xrefs: Vec<(u64, u64, i64)>,
    /// Last `api jumpto` target.
    pub cursor_ea: u64,
    /// Radix set by `set_default_radix` (0 = not set).
    pub default_radix: u64,
    pub pending_renames: Vec<(u64, String)>,
    pub pending_comments: Vec<(u64, String)>,
    pub pending_patches: Vec<(u64, Vec<u8>)>,
    /// Every `api mutate` request recorded verbatim:
    /// (funcname, a1, a2, a3, text), drained by `take_mutations`.
    pub pending_mutations: Vec<(String, u64, i64, u64, String)>,
}

struct Session {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    state: ShimState,
}

pub struct WinePlugin {
    name: String,
    version: String,
    flags: u32,
    session: RefCell<Option<Session>>,
    dll_path: String,
    /// True when the EA32 shim (`ida.exe`, 32-bit `ea_t`) was selected
    /// for this plugin; drives the >= 4 GiB guard in `init`.
    ea32: bool,
    init_logs: std::sync::Mutex<Vec<String>>,
}

// Session holds Child/ChildStdin/Receiver which are Send but not Sync, and
// the RefCell makes WinePlugin !Sync. The plugin host stores
// Box<dyn HexRaysPlugin> (Send + Sync) and calls hooks serialized by the app
// (&self for read-only hooks, &mut self for mutation), so no concurrent access
// happens.
unsafe impl Send for WinePlugin {}
unsafe impl Sync for WinePlugin {}

/// Which shim a plugin needs, by the host image it imports from:
/// EA64 plugins (IDA 7.0+ `ida64.exe`) or EA32 plugins (IDA <=8.4
/// `ida.exe`; both are x86-64 PEs, only `ea_t` width differs). The
/// host cannot tell them apart by PE machine type, so selection
/// reads the plugin's import descriptor DLL names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShimKind {
    Ea64,
    Ea32,
}

impl ShimKind {
    fn exe_name(self) -> &'static str {
        match self {
            ShimKind::Ea64 => "ida64.exe",
            ShimKind::Ea32 => "ida.exe",
        }
    }
}

/// DLL names from a PE's normal import descriptors (directory 1),
/// in descriptor order. This mirrors the walk in
/// `crate::formats::pe`; that loader cannot be reused here because
/// it keeps import *function* names only and drops the normal-import
/// DLL names (delay-load DLL names survive only as load messages).
/// Returns an empty vec on any malformed/truncated input.
fn pe_import_dll_names(bytes: &[u8]) -> Vec<String> {
    fn rd16(b: &[u8], off: usize) -> Option<u16> {
        Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
    }
    fn rd32(b: &[u8], off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
    }
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return Vec::new();
    }
    let Some(pe) = rd32(bytes, 0x3c).map(|v| v as usize) else {
        return Vec::new();
    };
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Vec::new();
    }
    let coff = pe + 4;
    let (Some(nsections), Some(opt_size)) = (rd16(bytes, coff + 2), rd16(bytes, coff + 16)) else {
        return Vec::new();
    };
    let opt = coff + 20;
    let plus = rd16(bytes, opt) == Some(0x20b);
    let dirs_off = opt + if plus { 112 } else { 96 };
    let ndirs = rd32(bytes, opt + if plus { 108 } else { 92 }).unwrap_or(16);
    if ndirs <= 1 {
        return Vec::new();
    }
    // Section table: (virtual_address, span, raw_ptr) for RVA mapping.
    let sec_off = opt + opt_size as usize;
    let mut secs: Vec<(u64, u64, u64)> = Vec::new();
    for i in 0..nsections as usize {
        let base = sec_off + i * 40;
        let (Some(vsize), Some(va), Some(raw_size), Some(raw_ptr)) = (
            rd32(bytes, base + 8),
            rd32(bytes, base + 12),
            rd32(bytes, base + 16),
            rd32(bytes, base + 20),
        ) else {
            break;
        };
        secs.push((
            u64::from(va),
            u64::from(vsize).max(u64::from(raw_size)),
            u64::from(raw_ptr),
        ));
    }
    let rva_to_off = |rva: u64| -> Option<usize> {
        secs.iter().find_map(|(va, span, raw_ptr)| {
            (rva >= *va && rva < va + span).then_some((raw_ptr + (rva - va)) as usize)
        })
    };
    let Some(imp_rva) = rd32(bytes, dirs_off + 8).filter(|&r| r != 0) else {
        return Vec::new();
    };
    let Some(mut at) = rva_to_off(u64::from(imp_rva)) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for _ in 0..4096 {
        let (Some(oft), Some(name_rva), Some(ft)) =
            (rd32(bytes, at), rd32(bytes, at + 12), rd32(bytes, at + 16))
        else {
            break;
        };
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        if name_rva != 0 {
            if let Some(noff) = rva_to_off(u64::from(name_rva)) {
                let end = bytes[noff..]
                    .iter()
                    .position(|&x| x == 0)
                    .map(|e| noff + e)
                    .unwrap_or(bytes.len());
                names.push(String::from_utf8_lossy(&bytes[noff..end]).into_owned());
            }
        }
        at += 20;
    }
    names
}

/// First import DLL name (descriptor order) that selects a shim:
/// `ida.exe` = EA32, `ida64.exe` = EA64 (compared case-insensitively,
/// as PE import names are case-insensitive). A plugin importing both
/// gets the first descriptor's shim; real plugins import only one.
pub fn kind_from_import_names(names: &[String]) -> Option<ShimKind> {
    names.iter().find_map(|n| {
        if n.eq_ignore_ascii_case("ida.exe") {
            Some(ShimKind::Ea32)
        } else if n.eq_ignore_ascii_case("ida64.exe") {
            Some(ShimKind::Ea64)
        } else {
            None
        }
    })
}

fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// Shim kind for a plugin's bytes: import descriptors first, then a
/// plain byte search for the `ida.exe\0`/`ida64.exe\0` import-name
/// strings (earliest occurrence wins) for files the descriptor walk
/// could not parse, then the historical `ida64.exe` default.
pub fn shim_kind_for_bytes(bytes: &[u8]) -> ShimKind {
    if let Some(kind) = kind_from_import_names(&pe_import_dll_names(bytes)) {
        return kind;
    }
    match (
        find_ascii_ci(bytes, b"ida.exe\0"),
        find_ascii_ci(bytes, b"ida64.exe\0"),
    ) {
        (Some(ea32_at), Some(ea64_at)) => {
            if ea32_at < ea64_at {
                ShimKind::Ea32
            } else {
                ShimKind::Ea64
            }
        }
        (Some(_), None) => ShimKind::Ea32,
        _ => ShimKind::Ea64,
    }
}

fn shim_kind_for_plugin(path: &std::path::Path) -> ShimKind {
    match std::fs::read(path) {
        Ok(bytes) => shim_kind_for_bytes(&bytes),
        Err(_) => ShimKind::Ea64,
    }
}

pub fn kind_from_shim_path(path: &std::path::Path) -> ShimKind {
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) if name.eq_ignore_ascii_case("ida.exe") => ShimKind::Ea32,
        _ => ShimKind::Ea64,
    }
}

fn find_shim(kind: ShimKind) -> Option<(std::path::PathBuf, ShimKind)> {
    if let Ok(p) = std::env::var("DECOMPILATIONCRAFT_IDA_SHIM") {
        let pb = std::path::PathBuf::from(p);
        if pb.exists() {
            // The override wins over import-based selection; its
            // width follows the file name (ida.exe = EA32).
            return Some((pb.clone(), kind_from_shim_path(&pb)));
        }
    }
    let exe_name = kind.exe_name();
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(format!("tools/wine-ida-shim/build/{exe_name}")));
            candidates.push(dir.join(exe_name));
        }
    }
    candidates.push(std::path::PathBuf::from(format!(
        "tools/wine-ida-shim/build/{exe_name}"
    )));
    candidates.push(std::path::PathBuf::from(exe_name));
    candidates
        .into_iter()
        .find(|p| p.exists())
        .map(|p| (p, kind))
}

fn is_pe_dll(path: &std::path::Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    bytes.get(pe_off..pe_off + 4) == Some(b"PE\0\0")
}

impl WinePlugin {
    pub fn load(dll_path: &std::path::Path) -> Result<Self, String> {
        if !is_pe_dll(dll_path) {
            return Err(format!("{} is not a PE DLL", dll_path.display()));
        }
        let want_kind = shim_kind_for_plugin(dll_path);
        let (shim, shim_kind) = find_shim(want_kind).ok_or_else(|| {
            format!(
                "IDA shim ({}) not found: build tools/wine-ida-shim or set DECOMPILATIONCRAFT_IDA_SHIM",
                want_kind.exe_name()
            )
        })?;
        let (mut cmd, is_wine) = if cfg!(windows) {
            let mut c = Command::new(&shim);
            c.arg(dll_path);
            (c, false)
        } else {
            let wine = std::env::var("WINE").unwrap_or_else(|_| "wine".to_string());
            let mut c = Command::new(wine);
            c.arg(&shim).arg(dll_path);
            (c, true)
        };
        let _ = is_wine;
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn shim {}: {e}", shim.display()))?;
        let stdin = child.stdin.take().ok_or("no shim stdin")?;
        let stdout = child.stdout.take().ok_or("no shim stdout")?;
        let (tx, rx) = channel::<String>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut session = Session {
            child,
            stdin,
            lines: rx,
            state: ShimState::default(),
        };
        let ready = read_until(&mut session, "ready", Duration::from_secs(120))?;
        // ready\t<flags>\t<version>\t<name>
        let text = ready
            .iter()
            .find(|l| l.starts_with("ready\t"))
            .cloned()
            .ok_or_else(|| format!("shim did not report ready: {ready:?}"))?;
        let mut parts = text.splitn(4, '\t');
        let _ = parts.next();
        let flags: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let version = parts.next().unwrap_or("0").to_string();
        let name = parts.next().unwrap_or("wine-plugin").trim().to_string();
        Ok(Self {
            name,
            version,
            flags,
            session: RefCell::new(Some(session)),
            dll_path: dll_path.to_string_lossy().into_owned(),
            ea32: shim_kind == ShimKind::Ea32,
            init_logs: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// Take the renames recorded from shim `api set_name` requests.
    pub fn take_renames(&self) -> Vec<(u64, String)> {
        self.session
            .borrow_mut()
            .as_mut()
            .map(|s| std::mem::take(&mut s.state.pending_renames))
            .unwrap_or_default()
    }

    /// Take the comments recorded from shim `api set_cmt` requests.
    pub fn take_comments(&self) -> Vec<(u64, String)> {
        self.session
            .borrow_mut()
            .as_mut()
            .map(|s| std::mem::take(&mut s.state.pending_comments))
            .unwrap_or_default()
    }

    /// Take the patches recorded from shim `api patch_bytes` requests.
    /// Take every mutation recorded from shim `api mutate` requests:
    /// (funcname, a1, a2, a3, text) in request order.
    pub fn take_mutations(&self) -> Vec<(String, u64, i64, u64, String)> {
        self.session
            .borrow_mut()
            .as_mut()
            .map(|s| std::mem::take(&mut s.state.pending_mutations))
            .unwrap_or_default()
    }

    pub fn take_patches(&self) -> Vec<(u64, Vec<u8>)> {
        self.session
            .borrow_mut()
            .as_mut()
            .map(|s| std::mem::take(&mut s.state.pending_patches))
            .unwrap_or_default()
    }
}

fn read_until(
    session: &mut Session,
    marker: &str,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    let mut got = Vec::new();
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(format!("timeout waiting for shim '{marker}'"));
        }
        let remaining = deadline - now;
        match session.lines.recv_timeout(remaining) {
            Ok(line) => {
                if line.starts_with("api ") {
                    handle_api(session, &line)?;
                    continue;
                }
                if line.starts_with("error") {
                    return Err(format!("shim error: {line}"));
                }
                let done =
                    line.starts_with(marker) && (marker != "ready" || line.starts_with("ready\t"));
                got.push(line);
                if done {
                    return Ok(got);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                return Err(format!("timeout waiting for shim '{marker}'"));
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err("shim closed its output (plugin failed to load?)".to_string());
            }
        }
    }
}

fn send_line(session: &mut Session, line: &str) -> Result<(), String> {
    writeln!(session.stdin, "{line}").map_err(|e| format!("shim write: {e}"))?;
    session
        .stdin
        .flush()
        .map_err(|e| format!("shim flush: {e}"))
}

fn single_line(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}

fn parse_hex_addr(s: &str) -> Option<u64> {
    let t = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(t, 16).ok()
}

fn next_token(s: &str) -> (&str, &str) {
    let t = s.trim_start();
    match t.find(|c: char| c.is_whitespace()) {
        Some(i) => (&t[..i], t[i..].trim_start()),
        None => (t, ""),
    }
}

/// Split an operands string on top-level commas; commas inside
/// `[...]`, `{...}` or `(...)` (ARM `[r1, #4]`, register lists)
/// do not start a new operand.
fn split_operands(operands: &str) -> Vec<&str> {
    if operands.trim().is_empty() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in operands.char_indices() {
        match c {
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(operands[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(operands[start..].trim());
    parts
}

fn operand_at(operands: &str, op: usize) -> Option<&str> {
    split_operands(operands).into_iter().nth(op)
}

/// First integer literal in `text` (`0x10`, `-0x10`, `42`, `#5`):
/// a decimal digit must not be part of a register-like token
/// (`r0`), as in `idc_host`'s immediate scan.
fn parse_operand_int(text: &str) -> Option<i128> {
    let bytes = text.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while i < bytes.len() {
        let negative = bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit();
        let hex_start = if negative { i + 1 } else { i };
        let is_hex = hex_start + 1 < bytes.len()
            && bytes[hex_start] == b'0'
            && (bytes[hex_start + 1] == b'x' || bytes[hex_start + 1] == b'X');
        if negative || is_hex {
            let start = if is_hex { hex_start + 2 } else { hex_start };
            let radix = if is_hex { 16 } else { 10 };
            let mut end = start;
            while end < bytes.len() && (bytes[end] as char).is_digit(radix) {
                end += 1;
            }
            if end > start {
                if let Ok(value) = i128::from_str_radix(&text[start..end], radix) {
                    return Some(if negative { -value } else { value });
                }
            }
        } else if bytes[i].is_ascii_digit() && (i == 0 || !is_ident(bytes[i - 1])) {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if let Ok(value) = text[i..end].parse::<i128>() {
                return Some(value);
            }
        }
        i += 1;
    }
    None
}

/// Drop leading size qualifiers (`byte ptr`, `qword`, ...) so the
/// bare operand token remains.
fn strip_size_words(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        let end = text.find(|c: char| c.is_whitespace()).unwrap_or(text.len());
        let first = text[..end].to_ascii_lowercase();
        if !matches!(
            first.as_str(),
            "byte"
                | "word"
                | "dword"
                | "qword"
                | "tbyte"
                | "xmmword"
                | "ymmword"
                | "zmmword"
                | "ptr"
        ) {
            return text;
        }
        text = &text[end..];
    }
}

/// Whole-token integer (`0x10`, `-5`, `#42`, `$42`), if the operand
/// is nothing but an immediate/address literal.
fn parse_whole_int(text: &str) -> Option<i128> {
    let t = strip_size_words(text).trim();
    let t = t.trim_start_matches(|c| c == '#' || c == '$').trim();
    let (negative, digits) = if let Some(rest) = t.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = t.strip_prefix('+') {
        (false, rest)
    } else {
        (false, t)
    };
    let hex = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"));
    let (radix, digits) = match hex {
        Some(hex) => (16, hex),
        None => (10, digits),
    };
    if digits.is_empty() || !digits.bytes().all(|b| (b as char).is_digit(radix)) {
        return None;
    }
    let value = i128::from_str_radix(digits, radix).ok()?;
    Some(if negative { -value } else { value })
}

/// Whether the operand is a register token (`rax`, `r0`, `$t0`,
/// `xmm12`): a bare token of a register shape, not a plain
/// identifier such as a named call target (`printf`).
fn is_reg_token(text: &str) -> bool {
    let t = strip_size_words(text).trim();
    let t = t.trim_start_matches(|c| c == '%' || c == '$');
    let t = t.trim_end_matches('!');
    if t.is_empty() || !t.as_bytes()[0].is_ascii_alphabetic() {
        return false;
    }
    if !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.') {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "ax" | "bx"
            | "cx"
            | "dx"
            | "si"
            | "di"
            | "sp"
            | "bp"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "esp"
            | "ebp"
            | "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rsp"
            | "rbp"
            | "al"
            | "bl"
            | "cl"
            | "dl"
            | "ah"
            | "bh"
            | "ch"
            | "dh"
            | "spl"
            | "bpl"
            | "sil"
            | "dil"
            | "ip"
            | "eip"
            | "rip"
            | "cs"
            | "ds"
            | "es"
            | "fs"
            | "gs"
            | "ss"
            | "lr"
            | "pc"
            | "fp"
            | "sl"
            | "sb"
            | "gp"
            | "tp"
            | "ra"
            | "at"
            | "zero"
            | "xzr"
            | "wzr"
            | "wsp"
            | "usp"
            | "ssp"
            | "ap"
            | "pv"
            | "ps"
            | "st"
            | "cr"
            | "ctr"
            | "xer"
            | "sr"
            | "ccr"
            | "cpsr"
            | "spsr"
    ) {
        return true;
    }
    // Numbered families: `r0`..`r31`, `x0`..`x30`, `w0`..`w30`, the
    // SIMD/FP `q`/`d`/`s`/`h`/`b`/`v`/`p`/`f` banks, MIPS `v0`/`t0`/
    // `a0`/`s0`/`k0`, and the x86 `xmm`/`ymm`/`zmm`/`mm`/`st`/`cr`/
    // `dr` banks.
    let numbered = |prefixes: &[&str], max: u32| -> bool {
        prefixes.iter().any(|p| {
            let Some(rest) = lower.strip_prefix(p) else {
                return false;
            };
            // x86 `r8b`/`r9w`/`r10d` size suffixes on `r` registers.
            let rest = if *p == "r" && matches!(rest.as_bytes().last(), Some(b'b' | b'w' | b'd')) {
                &rest[..rest.len() - 1]
            } else {
                rest
            };
            !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
                && rest.parse::<u32>().is_ok_and(|n| n <= max)
        })
    };
    numbered(
        &[
            "r", "x", "w", "q", "d", "s", "h", "b", "v", "p", "f", "t", "a", "k",
        ],
        31,
    ) || numbered(&["xmm", "ymm", "zmm"], 31)
        || numbered(&["mm", "st", "cr", "dr", "fr", "xd"], 31)
        || numbered(&["bnd"], 7)
}

/// Simplified IDA operand type for the shim: 3 = memory (contains
/// `[`), 1 = immediate (whole-token integer literal), 2 = register
/// token, otherwise 0. Memory is tested first so a displacement
/// inside `[...]` is not mistaken for an immediate.
fn operand_type_code(text: &str) -> u32 {
    let t = text.trim();
    if t.is_empty() {
        0
    } else if t.contains('[') {
        3
    } else if parse_whole_int(t).is_some() {
        1
    } else if is_reg_token(t) {
        2
    } else {
        0
    }
}

fn head_reply(session: &Session, ea_tok: Option<&str>, next: bool) -> String {
    let Some(ea) = ea_tok.and_then(parse_hex_addr) else {
        return format!("ok {}", BADADDR);
    };
    let addr = if next {
        let idx = session.state.head_addrs.partition_point(|a| *a <= ea);
        session.state.head_addrs.get(idx).copied()
    } else {
        let idx = session.state.head_addrs.partition_point(|a| *a < ea);
        idx.checked_sub(1)
            .and_then(|i| session.state.head_addrs.get(i).copied())
    };
    match addr {
        Some(a) => format!("ok {a:X}"),
        None => format!("ok {}", BADADDR),
    }
}

fn decompile_text_entry_for(session: &Session, ea: u64) -> Option<(u64, &str)> {
    if let Some(text) = session.state.pseudocode.get(&ea) {
        return Some((ea, text.as_str()));
    }
    if !session.state.func_ranges.is_empty() {
        let start = session
            .state
            .func_ranges
            .iter()
            .find(|(s, e, _)| ea >= *s && ea < *e)
            .map(|(s, _, _)| *s);
        return start.and_then(|s| session.state.pseudocode.get(&s).map(|t| (s, t.as_str())));
    }
    let idx = session.state.pseudo_addrs.partition_point(|a| *a <= ea);
    idx.checked_sub(1)
        .and_then(|i| session.state.pseudo_addrs.get(i))
        .and_then(|a| session.state.pseudocode.get(a).map(|t| (*a, t.as_str())))
}

fn decompile_text_for(session: &Session, ea: u64) -> Option<&str> {
    decompile_text_entry_for(session, ea).map(|(_, text)| text)
}

/// Microcode wire text for the function containing `ea` (exact
/// entry first, then the containing func range, then the greatest
/// seeded microcode addr <= ea), mirroring `decompile_text_entry_for`.
fn microcode_entry_for(session: &Session, ea: u64) -> Option<(u64, &str)> {
    if let Some(text) = session.state.microcode.get(&ea) {
        return Some((ea, text.as_str()));
    }
    if !session.state.func_ranges.is_empty() {
        let start = session
            .state
            .func_ranges
            .iter()
            .find(|(s, e, _)| ea >= *s && ea < *e)
            .map(|(s, _, _)| *s);
        return start.and_then(|s| session.state.microcode.get(&s).map(|t| (s, t.as_str())));
    }
    let idx = session.state.microcode_addrs.partition_point(|a| *a <= ea);
    idx.checked_sub(1)
        .and_then(|i| session.state.microcode_addrs.get(i))
        .and_then(|a| session.state.microcode.get(a).map(|t| (*a, t.as_str())))
}

/// Decode an even-length hex string into bytes.
fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    let mut pattern = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let pair = std::str::from_utf8(pair).ok()?;
        pattern.push(u8::from_str_radix(pair, 16).ok()?);
    }
    Some(pattern)
}

/// First match of `pattern` at or after `ea`, searching the segment
/// containing `ea` from `ea`, then following segments in address order.
fn search_bytes(session: &Session, ea: u64, pattern: &[u8]) -> Option<u64> {
    if pattern.is_empty() || pattern.len() > 4096 {
        return None;
    }
    let mut segments: Vec<&(u64, Vec<u8>)> = session.state.memory.iter().collect();
    segments.sort_by_key(|segment| segment.0);
    for (start, data) in segments {
        let Some(seg_end) = start.checked_add(data.len() as u64) else {
            continue;
        };
        if seg_end <= ea {
            continue;
        }
        let offset = if ea > *start {
            (ea - *start) as usize
        } else {
            0
        };
        if let Some(pos) = data[offset..]
            .windows(pattern.len())
            .position(|window| window == pattern)
        {
            return Some(*start + offset as u64 + pos as u64);
        }
    }
    None
}

/// First match of `pattern` under `mask` (byte & mask == pattern &
/// mask per position) at or after `origin` within bounds
/// `start`/`end`, searching the snapshot segments in address order.
/// The wire order encodes direction: `start <= end` searches
/// forward from `origin`, `start > end` searches backward from
/// `origin` down to `end`. A match must fit inside one memory
/// segment and inside [min(start,end), max(start,end)) (an `end` of
/// BADADDR in the forward direction means unbounded above).
/// Returns None for an empty/oversized (>4096) pattern, a mask of a
/// different length, or no match. Answered `ok BADADDR` on None.
fn search_bytes_mask(
    session: &Session,
    origin: u64,
    pattern: &[u8],
    mask: &[u8],
    start: u64,
    end: u64,
) -> Option<u64> {
    if pattern.is_empty() || pattern.len() > 4096 || mask.len() != pattern.len() {
        return None;
    }
    let patlen = pattern.len() as u64;
    let backward = end != BADADDR && start > end;
    let lo = start.min(end);
    let hi = start.max(end);
    if hi != BADADDR && hi < patlen {
        return None;
    }
    let matches = |data: &[u8], pos: usize| -> bool {
        data[pos..pos + pattern.len()]
            .iter()
            .zip(pattern.iter().zip(mask.iter()))
            .all(|(byte, (want, m))| byte & m == want & m)
    };
    let mut segments: Vec<&(u64, Vec<u8>)> = session.state.memory.iter().collect();
    segments.sort_by_key(|segment| segment.0);
    if backward {
        let cand_hi = origin.min(hi.saturating_sub(patlen));
        for (seg_start, data) in segments.iter().rev() {
            if data.len() < pattern.len() {
                continue;
            }
            let seg_end = match seg_start.checked_add(data.len() as u64) {
                Some(v) => v,
                None => continue,
            };
            let win_hi = (seg_end - patlen).min(cand_hi);
            let win_lo = (*seg_start).max(lo);
            if win_lo > win_hi {
                continue;
            }
            let off_lo = (win_lo - *seg_start) as usize;
            let off_hi = (win_hi - *seg_start) as usize;
            for pos in (off_lo..=off_hi).rev() {
                if matches(data, pos) {
                    return Some(*seg_start + pos as u64);
                }
            }
        }
        None
    } else {
        let cand_lo = origin.max(lo);
        for (seg_start, data) in &segments {
            if data.len() < pattern.len() {
                continue;
            }
            let seg_end = match seg_start.checked_add(data.len() as u64) {
                Some(v) => v,
                None => continue,
            };
            let mut win_hi = seg_end - patlen;
            if hi != BADADDR {
                win_hi = win_hi.min(hi - patlen);
            }
            let win_lo = (*seg_start).max(cand_lo);
            if win_lo > win_hi {
                continue;
            }
            let off_lo = (win_lo - *seg_start) as usize;
            let off_hi = (win_hi - *seg_start) as usize;
            for pos in off_lo..=off_hi {
                if matches(data, pos) {
                    return Some(*seg_start + pos as u64);
                }
            }
        }
        None
    }
}

/// Remove the session heads of the item containing `ea`: the head
/// at `ea` with its length, or the greatest head before `ea` that
/// covers it (its [head, head+len) range), or just `ea` itself when
/// no head covers it. Flags are not interpreted (the wire carries
/// no item count: this is the single item at `ea`). Returns true
/// whenever `ea` parsed (even if no head was removed) so the caller
/// replies `ok 1`; the heads are dropped from both the map and the
/// sorted addr list, so later next/prev_head/insn queries move on.
fn del_items(session: &mut Session, ea: u64) -> bool {
    let (item_start, item_end) = match session.state.heads.get(&ea) {
        Some((len, _, _)) => (ea, ea.saturating_add(*len as u64)),
        None => {
            let containing = session
                .state
                .head_addrs
                .iter()
                .copied()
                .filter(|h| *h < ea)
                .rev()
                .find(|h| {
                    ea < h.saturating_add(
                        session
                            .state
                            .heads
                            .get(h)
                            .map(|(len, _, _)| *len as u64)
                            .unwrap_or(0),
                    )
                });
            match containing {
                Some(head) => {
                    let len = session
                        .state
                        .heads
                        .get(&head)
                        .map(|(len, _, _)| *len as u64)
                        .unwrap_or(0);
                    (head, head.saturating_add(len))
                }
                None => (ea, ea.saturating_add(1)),
            }
        }
    };
    let item_end = item_end.max(item_start.saturating_add(1));
    session
        .state
        .heads
        .retain(|addr, _| *addr < item_start || *addr >= item_end);
    session
        .state
        .head_addrs
        .retain(|addr| *addr < item_start || *addr >= item_end);
    true
}

/// Apply `bytes` at `ea` in the snapshot segment containing it and
/// queue the patch for the host. Returns false (applying nothing)
/// when the patch is empty, over the 4096-byte cap, has no containing
/// segment, or would span past that segment's end.
fn apply_patch(session: &mut Session, ea: u64, bytes: Vec<u8>) -> bool {
    if bytes.is_empty() || bytes.len() > 4096 {
        return false;
    }
    let Some(end) = ea.checked_add(bytes.len() as u64) else {
        return false;
    };
    let Some(idx) = session.state.memory.iter().position(|(start, data)| {
        let Some(seg_end) = start.checked_add(data.len() as u64) else {
            return false;
        };
        ea >= *start && end <= seg_end
    }) else {
        return false;
    };
    let off = (ea - session.state.memory[idx].0) as usize;
    session.state.memory[idx].1[off..off + bytes.len()].copy_from_slice(&bytes);
    session.state.pending_patches.push((ea, bytes));
    true
}

/// Answer one `api ...` request from the shim with an `ok ...` reply.
/// `decompile_text` is multi-line: a single write of
/// `ok <n> [<func_ea_hex>]\n` (the func-ea token is ignored by older
/// shims, which stop parsing at the count) plus the n pseudocode
/// lines, which the shim reads raw.
fn handle_api(session: &mut Session, line: &str) -> Result<(), String> {
    let (_, rest) = next_token(line);
    let (verb, rest) = next_token(rest);
    if verb == "decompile_text" {
        let (ea_tok, _) = next_token(rest);
        let entry = match parse_hex_addr(ea_tok) {
            Some(ea) => decompile_text_entry_for(session, ea),
            None => None,
        };
        let mut payload = String::from("ok 0\n");
        if let Some((func_ea, text)) = entry {
            if !text.is_empty() {
                let lines: Vec<&str> = text.split('\n').collect();
                payload = format!("ok {} {:X}\n", lines.len(), func_ea);
                for l in lines {
                    payload.push_str(l);
                    payload.push('\n');
                }
            }
        }
        session
            .stdin
            .write_all(payload.as_bytes())
            .map_err(|e| format!("shim write: {e}"))?;
        return session
            .stdin
            .flush()
            .map_err(|e| format!("shim flush: {e}"));
    }
    if verb == "microcode" {
        // Multi-line like decompile_text: `ok <n> <func_ea_hex>\n`
        // plus the n BLOCK/INSN wire lines (see
        // PluginContext::microcode). `ok 0` when unseeded.
        let (ea_tok, _) = next_token(rest);
        let entry = match parse_hex_addr(ea_tok) {
            Some(ea) => microcode_entry_for(session, ea),
            None => None,
        };
        let mut payload = String::from("ok 0\n");
        if let Some((func_ea, text)) = entry {
            if !text.is_empty() {
                let lines: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();
                payload = format!("ok {} {:X}\n", lines.len(), func_ea);
                for l in lines {
                    payload.push_str(l);
                    payload.push('\n');
                }
            }
        }
        session
            .stdin
            .write_all(payload.as_bytes())
            .map_err(|e| format!("shim write: {e}"))?;
        return session
            .stdin
            .flush()
            .map_err(|e| format!("shim flush: {e}"));
    }
    let reply = api_reply(session, line);
    send_line(session, &reply)
}

/// Format a `generic` reply: `ok <dec>`, plus ` <string>` when the
/// string part is non-empty, as a single line.
fn generic_ok(value: u64, text: &str) -> String {
    let text = single_line(text);
    let text = text.trim();
    if text.is_empty() {
        format!("ok {value}")
    } else {
        format!("ok {value} {text}")
    }
}

/// Format a signed generic reply (e.g. `-1` for a missing function
/// number) with the same optional string part as `generic_ok`.
fn generic_ok_i64(value: i64, text: &str) -> String {
    let text = single_line(text);
    let text = text.trim();
    if text.is_empty() {
        format!("ok {value}")
    } else {
        format!("ok {value} {text}")
    }
}

fn generic_addr_ok(value: u64) -> String {
    if value == BADADDR {
        generic_ok_i64(-1, "")
    } else {
        generic_ok(value, "")
    }
}

fn seg_containing(state: &ShimState, ea: u64) -> Option<&(u64, u64, u32, String)> {
    state
        .segments
        .iter()
        .find(|(start, end, _, _)| ea >= *start && ea < *end)
}

/// Segment for a generic seg query: the segment containing `a1`,
/// except by-number queries (`..._by_num...`, `getnseg`), whose
/// `a1` is an index; a small `a1` in no segment is also an index.
fn seg_for<'a>(state: &'a ShimState, name: &str, a1: u64) -> Option<&'a (u64, u64, u32, String)> {
    if name.contains("by_num") || name.contains("getnseg") || name.contains("getn_seg") {
        return usize::try_from(a1).ok().and_then(|i| state.segments.get(i));
    }
    seg_containing(state, a1)
        .or_else(|| usize::try_from(a1).ok().and_then(|i| state.segments.get(i)))
}

fn func_containing(state: &ShimState, ea: u64) -> Option<&(u64, u64, String)> {
    state
        .func_ranges
        .iter()
        .find(|(start, end, _)| ea >= *start && ea < *end)
}

/// Function for a generic func query: the function containing `a1`,
/// or the `a1`-th function for by-number queries.
fn func_for<'a>(state: &'a ShimState, name: &str, a1: u64) -> Option<&'a (u64, u64, String)> {
    if name.contains("by_num") {
        return usize::try_from(a1)
            .ok()
            .and_then(|i| state.func_ranges.get(i));
    }
    func_containing(state, a1)
}

/// Name at `ea`: the exact symbol entry if any, else the containing
/// function's stored name, else empty.
fn name_for(state: &ShimState, ea: u64) -> String {
    if let Some(name) = state.names.get(&ea) {
        return name.clone();
    }
    func_containing(state, ea)
        .map(|(_, _, name)| name.clone())
        .unwrap_or_default()
}

fn lflags(state: &ShimState) -> u64 {
    0x02 | if state.is64 { 0x04 } else { 0 } | if state.is_be { 0x20 } else { 0 }
}

/// Scalar `getinf(tag)` values derivable from the seeded dbinfo and
/// lflags; tags with no seeded field answer 0.
fn inf_tag_value(state: &ShimState, tag: u64) -> u64 {
    match tag {
        3 => lflags(state),                     // INF_LFLAGS
        12 | 19 | 21 | 27 | 93 => state.min_ea, // BASEADDR/MIN_EA/OMIN/PRIV_START/IMAGEBASE
        20 | 22 | 28 => state.max_ea,           // MAX_EA/OMAX/PRIV_END
        15 | 16 | 18 => state.entry_ea,         // START_IP/START_EA/MAIN
        _ => 0,
    }
}

fn head_at_or_containing(state: &ShimState, ea: u64) -> Option<(u64, &(u32, String, String))> {
    if let Some(h) = state.heads.get(&ea) {
        return Some((ea, h));
    }
    let idx = state.head_addrs.partition_point(|h| *h <= ea);
    idx.checked_sub(1)
        .and_then(|i| state.head_addrs.get(i).copied())
        .and_then(|h| {
            let (len, _, _) = state.heads.get(&h)?;
            (ea < h.saturating_add(*len as u64)).then(|| (h, state.heads.get(&h).unwrap()))
        })
}

fn memory_byte(state: &ShimState, ea: u64) -> Option<u8> {
    for (start, data) in &state.memory {
        if ea >= *start {
            let off = (ea - *start) as usize;
            if off < data.len() {
                return Some(data[off]);
            }
        }
    }
    None
}

fn read_c_string_bytes(state: &ShimState, ea: u64, max: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..max {
        let Some(addr) = ea.checked_add(i as u64) else {
            break;
        };
        match memory_byte(state, addr) {
            Some(0) | None => break,
            Some(b) => out.push(b),
        }
    }
    out
}

/// Size of an `op_dtype_t` value from ua.hpp; zero for types whose
/// size depends on the processor model (tbyte/ldbl/packreal/bitfield).
fn dtype_size(state: &ShimState, dtype: u64) -> u64 {
    match dtype {
        0 => 1,  // dt_byte
        1 => 2,  // dt_word
        2 => 4,  // dt_dword
        3 => 4,  // dt_float
        4 => 8,  // dt_double
        7 => 8,  // dt_qword
        8 => 16, // dt_byte16
        9 | 13 | 14 => {
            if state.is64 {
                8
            } else {
                4
            }
        } // dt_code/dt_string/dt_unicode pointer
        11 => 6, // dt_fword
        16 => 32, // dt_byte32
        17 => 64, // dt_byte64
        18 => 2, // dt_half
        _ => 0,
    }
}

/// `get_dtype_by_size`: integer dtype for 1/2/4/8/16/32/64 bytes,
/// else dt_void.
fn dtype_by_size(size: u64) -> u64 {
    match size {
        1 => 0,   // dt_byte
        2 => 1,   // dt_word
        4 => 2,   // dt_dword
        8 => 7,   // dt_qword
        16 => 8,  // dt_byte16
        32 => 16, // dt_byte32
        64 => 17, // dt_byte64
        _ => 10,  // dt_void
    }
}

/// `get_dtype_flag`: FF_DATA combined with the IDA data-type bits
/// for the documented `op_dtype_t` values; 0 where no FF_ type exists.
fn dtype_flag(dtype: u64) -> u64 {
    const FF_DATA: u64 = 0x0000_0400;
    const FF_BYTE: u64 = 0x0000_0000;
    const FF_WORD: u64 = 0x1000_0000;
    const FF_DWORD: u64 = 0x2000_0000;
    const FF_QWORD: u64 = 0x3000_0000;
    const FF_TBYTE: u64 = 0x4000_0000;
    const FF_STRLIT: u64 = 0x5000_0000;
    const FF_OWORD: u64 = 0x7000_0000;
    const FF_FLOAT: u64 = 0x8000_0000;
    const FF_DOUBLE: u64 = 0x9000_0000;
    const FF_PACKREAL: u64 = 0xA000_0000;
    const FF_YWORD: u64 = 0xE000_0000;
    const FF_ZWORD: u64 = 0xF000_0000;
    match dtype {
        0 => FF_DATA | FF_BYTE,
        1 => FF_DATA | FF_WORD,
        2 => FF_DATA | FF_DWORD,
        3 => FF_DATA | FF_FLOAT,
        4 => FF_DATA | FF_DOUBLE,
        5 => FF_DATA | FF_TBYTE,
        6 => FF_DATA | FF_PACKREAL,
        7 => FF_DATA | FF_QWORD,
        8 => FF_DATA | FF_OWORD,
        13 | 14 => FF_DATA | FF_STRLIT,
        16 => FF_DATA | FF_YWORD,
        17 => FF_DATA | FF_ZWORD,
        18 => FF_DATA | FF_FLOAT,
        _ => 0,
    }
}

/// `get_flags_by_size`: bytes.hpp supports 1/2/4/8/16/32.
fn flags_by_size(size: u64) -> u64 {
    const FF_DATA: u64 = 0x0000_0400;
    match size {
        1 => FF_DATA, // FF_BYTE is 0
        2 => FF_DATA | 0x1000_0000,
        4 => FF_DATA | 0x2000_0000,
        8 => FF_DATA | 0x3000_0000,
        16 => FF_DATA | 0x7000_0000,
        32 => FF_DATA | 0xE000_0000,
        _ => 0,
    }
}

/// `is_*`/`has_*` value (1/0) for a generic query at `ea`: code/head
/// from the head table, data from segment membership without a head,
/// func/entry from the function ranges, comments/xrefs/names from
/// their seeded tables; predicates with no seeded state answer 0.
fn generic_is_value(state: &ShimState, name: &str, ea: u64, a2: i64) -> u64 {
    let a2u = a2 as u64;
    let value = if name == "is_64bit" {
        state.is64
    } else if name == "is_32bit" {
        !state.is64
    } else if name == "is_be" {
        state.is_be
    } else if name == "is_floating_dtype" {
        matches!(ea, 3 | 4 | 5 | 15 | 18)
    } else if name.contains("same_func") || name.contains("same_fchunk") {
        match (func_containing(state, ea), func_containing(state, a2u)) {
            (Some(a), Some(b)) => a.0 == b.0,
            _ => false,
        }
    } else if name.contains("same_segment") {
        match (seg_containing(state, ea), seg_containing(state, a2u)) {
            (Some(a), Some(b)) => a.0 == b.0,
            (None, None) => true,
            _ => false,
        }
    } else if name.contains("loaded_ea") {
        seg_containing(state, ea).is_some()
    } else if name == "is_database_loaded" {
        !state.segments.is_empty()
    } else if name.contains("hexrays_func") {
        func_containing(state, ea)
            .map(|(start, _, _)| state.pseudocode.contains_key(start))
            .unwrap_or(false)
    } else if name.contains("in_nlist") || name.contains("name_defined_locally") {
        state.names.get(&ea).is_some_and(|n| !n.is_empty())
    } else if name.contains("jump_or_flow") {
        state.xrefs.iter().any(|(_, t, ty)| *t == ea && *ty != 0)
    } else if name == "has_external_refs_ea" {
        let func = func_containing(state, ea)
            .or_else(|| state.func_ranges.iter().find(|(start, _, _)| *start == ea));
        state
            .xrefs
            .iter()
            .any(|(f, t, _)| *t == a2u && !func.is_some_and(|(s, e, _)| *f >= *s && *f < *e))
    } else if name.contains("func_tail") || name.contains("function_tail") {
        false
    } else if name == "is_tail" {
        state
            .heads
            .iter()
            .any(|(h, (len, _, _))| *h < ea && ea < h.saturating_add(*len as u64))
    } else if name.contains("any_name") || name.contains("user_name") {
        state.names.get(&ea).is_some_and(|n| !n.is_empty())
    } else if name.contains("cmt") {
        state.comments.contains_key(&ea)
    } else if name.contains("xref") || name.contains("cref") || name.contains("dref") {
        state.xrefs.iter().any(|(f, t, _)| *f == ea || *t == ea)
    } else if name.contains("unknown") {
        !state.heads.contains_key(&ea) && seg_containing(state, ea).is_some()
    } else if name.contains("public") {
        state.names.get(&ea).is_some_and(|n| !n.is_empty())
    } else if name.contains("code") || name.contains("head") {
        state.heads.contains_key(&ea)
    } else if name.contains("data") {
        seg_containing(state, ea).is_some() && !state.heads.contains_key(&ea)
    } else if name.contains("entry") {
        state.func_ranges.iter().any(|(start, _, _)| *start == ea)
    } else if name.contains("func") {
        func_containing(state, ea).is_some()
    } else if name.contains("seg") {
        seg_containing(state, ea).is_some()
    } else if name == "is_align"
        || name.starts_with("is_type_")
        || name == "is_enum"
        || name == "is_struct"
        || name == "is_union"
    {
        false
    } else {
        state.heads.contains_key(&ea)
    };
    value as u64
}

/// Generic seg query (`get_*seg*`/`get_segm_*`): the attribute is
/// in the funcname suffix (start/base/end/perm/bitness/name).
fn generic_seg_reply(state: &ShimState, name: &str, a1: u64) -> String {
    if name.contains("qty") || name.contains("count") {
        return generic_ok(state.segments.len() as u64, "");
    }
    if name.contains("first") {
        let value = state
            .segments
            .first()
            .map(|(start, _, _, _)| *start)
            .unwrap_or(BADADDR);
        return generic_addr_ok(value);
    }
    if name.contains("last") {
        let value = state
            .segments
            .last()
            .map(|(start, _, _, _)| *start)
            .unwrap_or(BADADDR);
        return generic_addr_ok(value);
    }
    if name.contains("next") {
        let value = state
            .segments
            .iter()
            .map(|(start, _, _, _)| *start)
            .filter(|start| *start > a1)
            .min()
            .unwrap_or(BADADDR);
        return generic_addr_ok(value);
    }
    if name.contains("prev") {
        let value = state
            .segments
            .iter()
            .map(|(start, _, _, _)| *start)
            .filter(|start| *start < a1)
            .max()
            .unwrap_or(BADADDR);
        return generic_addr_ok(value);
    }
    let seg = seg_for(state, name, a1);
    if name.contains("cmt") {
        let key = seg.map(|(start, _, _, _)| *start).unwrap_or(a1);
        let text = state.comments.get(&key).cloned().unwrap_or_default();
        return generic_ok(text.len() as u64, &text);
    }
    if name.contains("name") {
        let text = seg
            .map(|(_, _, _, seg_name)| seg_name.as_str())
            .unwrap_or("");
        return generic_ok(0, text);
    }
    let value = if name.contains("bitness") || name.contains("bits") {
        if state.is64 {
            64
        } else {
            32
        }
    } else if name.contains("perm") {
        seg.map(|(_, _, perm, _)| *perm as u64).unwrap_or(0)
    } else if name.contains("end") {
        seg.map(|(_, end, _, _)| *end).unwrap_or(0)
    } else if name.contains("para") {
        seg.map(|(start, _, _, _)| *start >> 4).unwrap_or(0)
    } else if (name.contains("num") && !name.contains("by_num"))
        || name.contains("index")
        || name.contains("idx")
    {
        state
            .segments
            .iter()
            .position(|(start, end, _, _)| a1 >= *start && a1 < *end)
            .map(|i| i as u64)
            .unwrap_or(0)
    } else if name.contains("start")
        || name.contains("base")
        || name.contains("_ea")
        || name.contains("by_num")
        || name.contains("getnseg")
        || name == "getseg"
    {
        seg.map(|(start, _, _, _)| *start).unwrap_or(0)
    } else {
        0
    };
    generic_addr_ok(value)
}

/// Generic func query (`get_*func*`/`get_*fchunk*`, incl.
/// `calc_func_size`): the attribute is in the funcname
/// (start/end/size/num/flags/name), or in `a2` for `get_func_attr`
/// (0/1/6 = start/end/size, as the dedicated verb).
fn generic_func_reply(state: &ShimState, name: &str, a1: u64, a2: i64) -> String {
    if name.contains("fchunk")
        && (name == "get_fchunk"
            || name == "get_next_fchunk"
            || name == "get_prev_fchunk"
            || name.contains("_info"))
    {
        return "ok 0".to_string();
    }
    if name == "get_func_cmt_rpt" {
        let key = func_containing(state, a1)
            .map(|(start, _, _)| *start)
            .unwrap_or(a1);
        let text = state.comments.get(&key).cloned().unwrap_or_default();
        return generic_ok(text.len() as u64, &text);
    }
    if name.contains("qty") || name.contains("count") {
        return generic_ok(state.func_ranges.len() as u64, "");
    }
    if name.contains("name") {
        return generic_ok(0, &name_for(state, a1));
    }
    if name.contains("next") {
        let value = state
            .func_ranges
            .iter()
            .map(|(start, _, _)| *start)
            .filter(|start| *start > a1)
            .min()
            .unwrap_or(BADADDR);
        return generic_addr_ok(value);
    }
    if name.contains("prev") {
        let value = state
            .func_ranges
            .iter()
            .map(|(start, _, _)| *start)
            .filter(|start| *start < a1)
            .max()
            .unwrap_or(BADADDR);
        return generic_addr_ok(value);
    }
    if (name.contains("num") || name.contains("idx") || name.contains("index"))
        && !name.contains("by_num")
    {
        let value = func_containing(state, a1)
            .and_then(|func| state.func_ranges.iter().position(|row| row.0 == func.0))
            .map(|i| i as i64)
            .unwrap_or(-1);
        return generic_ok_i64(value, "");
    }
    let func = func_for(state, name, a1);
    let value = if name.contains("end") {
        func.map(|(_, end, _)| *end).unwrap_or(0)
    } else if name.contains("size") {
        func.map(|(start, end, _)| end.saturating_sub(*start))
            .unwrap_or(0)
    } else if name.contains("attr") {
        match a2 {
            0 => func.map(|(start, _, _)| *start).unwrap_or(0),
            1 => func.map(|(_, end, _)| *end).unwrap_or(0),
            6 => func
                .map(|(start, end, _)| end.saturating_sub(*start))
                .unwrap_or(0),
            _ => 0,
        }
    } else if name.contains("flag") {
        if func.is_some() {
            8
        } else {
            0
        }
    } else if name.contains("bitness") || name.contains("bits") {
        if state.is64 {
            64
        } else {
            32
        }
    } else if name.contains("start")
        || name.contains("entry")
        || name.contains("_ea")
        || name == "get_func"
    {
        func.map(|(start, _, _)| *start).unwrap_or(0)
    } else {
        0
    };
    generic_addr_ok(value)
}

fn is_addr_name_mutation(name: &str) -> bool {
    matches!(
        name,
        "force_name" | "set_func_name_if_jumpfunc" | "set_function_name_if_jumpfunc"
    ) || name.starts_with("make_name_")
}

fn is_addr_cmt_mutation(name: &str) -> bool {
    name == "append_cmt"
        || name == "del_func_cmt"
        || name.starts_with("set_func_cmt")
        || name == "set_segment_cmt"
        || name == "set_segment_cmt_by_ea"
        || name == "set_segment_cmt_ex"
}

/// Record and (where the semantics are clear) apply one
/// `api mutate <funcname> <a1_hex> <a2_dec> <a3_hex> [<text>]`
/// request from a shim write-shaped body (`set_*`/`add_*`/`del_*`
/// and kin). Every request is appended to `pending_mutations`
/// first (drained by `WinePlugin::take_mutations`). Clear
/// semantics applied to the session tables: cref/dref add/del on
/// `xrefs`, func/segment add/del/range changes, address name set/del
/// (`names` + `pending_renames`), address/function/segment comment
/// set/append/del (`comments` + `pending_comments`). The reply is
/// `ok 1` when the mutation was applied or merely recorded, and
/// `ok 0` only when a targeted deletion matched nothing.
pub fn mutate_reply(
    state: &mut ShimState,
    funcname: &str,
    a1: u64,
    a2: i64,
    a3: u64,
    text: &str,
) -> String {
    let name = funcname.to_ascii_lowercase();
    state
        .pending_mutations
        .push((name.clone(), a1, a2, a3, text.to_string()));
    let a2u = a2 as u64;
    let mut applied = false;
    let mut recorded_ok = true;
    if name.contains("add_cref") {
        let ty = if a3 != 0 { a3 as i64 } else { 1 };
        state.xrefs.push((a1, a2u, ty));
        applied = true;
    } else if name.contains("add_dref") || name.contains("add_off_dref") {
        state.xrefs.push((a1, a2u, 0));
        applied = true;
    } else if name.starts_with("del_")
        && (name.contains("xref") || name.contains("cref") || name.contains("dref"))
    {
        let before = state.xrefs.len();
        state.xrefs.retain(|(f, t, _)| !(*f == a1 && *t == a2u));
        applied = state.xrefs.len() < before;
        recorded_ok = applied;
    } else if name == "add_func" {
        let end = if a2u > a1 {
            a2u
        } else {
            state
                .func_ranges
                .iter()
                .map(|(start, _, _)| *start)
                .filter(|start| *start > a1)
                .min()
                .or_else(|| seg_containing(state, a1).map(|(_, e, _, _)| *e))
                .unwrap_or(a1.saturating_add(1))
        };
        let nm = if text.is_empty() {
            name_for(state, a1)
        } else {
            text.to_string()
        };
        if !state.func_ranges.iter().any(|(start, _, _)| *start == a1) {
            state.func_ranges.push((a1, end, nm));
            state.func_ranges.sort_by_key(|(start, _, _)| *start);
        }
        applied = true;
    } else if name == "del_func" {
        let before = state.func_ranges.len();
        state
            .func_ranges
            .retain(|(start, end, _)| !(a1 >= *start && a1 < *end));
        applied = state.func_ranges.len() < before;
        recorded_ok = applied;
    } else if name == "set_func_start" || name == "set_func_end" || name == "set_func_end_ea" {
        if let Some(f) = state
            .func_ranges
            .iter_mut()
            .find(|(start, end, _)| a1 >= *start && a1 < *end)
        {
            if name.contains("start") {
                f.0 = a2u;
            } else {
                f.1 = a2u;
            }
            applied = true;
        }
        if applied && name.contains("start") {
            state.func_ranges.sort_by_key(|(start, _, _)| *start);
        }
    } else if name == "set_inf_attr" || name == "setinf" {
        match a1 {
            3 => {
                state.is64 = (a2u & 0x04) != 0;
                state.is_be = (a2u & 0x20) != 0;
                applied = true;
            }
            12 | 19 | 21 | 27 | 93 => {
                state.min_ea = a2u;
                applied = true;
            }
            20 | 22 | 28 => {
                state.max_ea = a2u;
                applied = true;
            }
            15 | 16 | 18 => {
                state.entry_ea = a2u;
                applied = true;
            }
            _ => {}
        }
    } else if name == "set_screen_ea" {
        state.cursor_ea = a1;
        applied = true;
    } else if name == "set_default_radix" {
        state.default_radix = a1;
        applied = true;
    } else if is_addr_cmt_mutation(&name) {
        if name.starts_with("del_") || text.is_empty() {
            applied = state.comments.remove(&a1).is_some();
            if applied {
                state.pending_comments.push((a1, String::new()));
            }
            recorded_ok = applied;
        } else {
            let stored = if name.starts_with("append_") {
                let cur = state.comments.get(&a1).cloned().unwrap_or_default();
                if cur.is_empty() {
                    text.to_string()
                } else {
                    format!("{cur} {text}")
                }
            } else {
                text.to_string()
            };
            state.comments.insert(a1, stored.clone());
            state.pending_comments.push((a1, stored));
            applied = true;
        }
    } else if name.starts_with("add_segm") || name.starts_with("add_segment") {
        let end = if a2u > a1 { a2u } else { a1.saturating_add(1) };
        let nm = if text.is_empty() {
            format!("SEG{a1:X}")
        } else {
            text.to_string()
        };
        state.segments.push((a1, end, a3 as u32, nm));
        state.segments.sort_by_key(|(start, _, _, _)| *start);
        applied = true;
    } else if name.starts_with("del_segm") || name.starts_with("del_segment") {
        let before = state.segments.len();
        state.segments.retain(|(start, _, _, _)| *start != a1);
        applied = state.segments.len() < before;
        recorded_ok = applied;
    } else if name.contains("segm") || name.contains("segment") {
        if name.contains("name") && !text.is_empty() {
            if let Some(s) = state
                .segments
                .iter_mut()
                .find(|(start, end, _, _)| a1 >= *start && a1 < *end)
            {
                s.3 = text.to_string();
                applied = true;
            }
        } else if name.contains("start") {
            if let Some(s) = state
                .segments
                .iter_mut()
                .find(|(start, end, _, _)| a1 >= *start && a1 < *end)
            {
                s.0 = a2u;
                applied = true;
            }
            if applied {
                state.segments.sort_by_key(|(start, _, _, _)| *start);
            }
        } else if name.contains("end") {
            if let Some(s) = state
                .segments
                .iter_mut()
                .find(|(start, end, _, _)| a1 >= *start && a1 < *end)
            {
                s.1 = a2u;
                applied = true;
            }
        }
    } else if name == "del_global_name" {
        applied = state.names.remove(&a1).is_some();
        if applied {
            state.pending_renames.push((a1, String::new()));
        }
        recorded_ok = applied;
    } else if is_addr_name_mutation(&name) && !text.is_empty() {
        state.names.insert(a1, text.to_string());
        state.pending_renames.push((a1, text.to_string()));
        if let Some(f) = state
            .func_ranges
            .iter_mut()
            .find(|(start, _, _)| *start == a1)
        {
            f.2 = text.to_string();
        }
        applied = true;
    }
    let ok = applied || recorded_ok;
    format!("ok {}", ok as u64)
}

/// Answer an `api generic <funcname> <a1_hex> <a2_dec>` request by
/// funcname family over the seeded state: `get_*seg*` from the
/// segments, `get_*func*`/`get_*fchunk*`/`calc_func_size*` from the
/// function ranges, `is_*`/`has_*` from heads/segments/functions/
/// names/comments/xrefs/dbinfo, `*head*` from the head table,
/// `*xref*`/`*cref*`/`*dref*` qty/first/next from the seeded xrefs,
/// `getinf`/`getinf_flag`/`inf_*` from the seeded dbinfo fields,
/// `*flag*` from head existence (2048), `get_dtype_*`/`get_flags_by_size`
/// from the documented IDA dtype tables, `*operand*` from the head
/// operand strings, `*item*`/`*insn*` size/end/mnemonic from the
/// head table, `*cmt*` from the comments, `*entry*` qty/name/ordinal
/// from the function ranges, string literals from the seeded memory,
/// `find_code`/`find_defined`/`find_not_func` from the head/func
/// tables, and `*name*`/`*type*`/`print_*` as the string part
/// (`name_for`). `find_*`/`search_*` with no seeded answer reply
/// `ok -1` (BADADDR in the shim). Everything else - including
/// netnode/debug-control/UI/type-system names, which have no seeded
/// backend - is a host-decided `ok 0`: the host did receive the query
/// and decided. `a2` is read by `get_func_attr`, operand queries
/// (operand index), xref next queries (current value), `getinf_flag`
/// (flag mask) and search direction flags.
pub fn generic_reply(state: &ShimState, funcname: &str, a1: u64, a2: i64) -> String {
    let name = funcname.to_ascii_lowercase();
    if name.starts_with("set_")
        || name.starts_with("add_")
        || name.starts_with("del_")
        || name.contains("netnode")
    {
        return "ok 0".to_string();
    }
    if name == "getinf" {
        return generic_ok(inf_tag_value(state, a1), "");
    }
    if name == "getinf_flag" {
        let flag = a2 as u64;
        let set = a1 == 3 && (lflags(state) & flag) != 0;
        return generic_ok(set as u64, "");
    }
    if name == "get_dtype_size" || name == "get_elt_size" {
        return generic_ok(dtype_size(state, a1), "");
    }
    if name == "get_dtype_by_size" {
        return generic_ok(dtype_by_size(a1), "");
    }
    if name == "get_dtype_flag" {
        return generic_ok(dtype_flag(a1), "");
    }
    if name == "get_flags_by_size" {
        return generic_ok(flags_by_size(a1), "");
    }
    if name == "get_default_radix" {
        return generic_ok(state.default_radix, "");
    }
    if name == "get_scalar_bt" {
        // typeinf.hpp: prefers integer base types for 1/2/4/8/16 bytes.
        let bt = match a1 {
            1 => 2,  // BT_INT8
            2 => 3,  // BT_INT16
            4 => 4,  // BT_INT32
            8 => 5,  // BT_INT64
            16 => 6, // BT_INT128
            _ => 0,  // BT_UNK
        };
        return generic_ok(bt, "");
    }
    if name == "get_max_strlit_length" {
        let len = read_c_string_bytes(state, a1, 4096).len() as u64;
        return generic_ok(len, "");
    }
    if name == "get_strlit_contents_utf8" || name == "get_strlit_contents" {
        let bytes = read_c_string_bytes(state, a1, 63);
        let text = String::from_utf8_lossy(&bytes);
        return generic_ok(bytes.len() as u64, &text);
    }
    if name == "find_code" || name == "find_defined" || name == "find_not_func" {
        let down = (a2 & 1) != 0 || (a2 & 0x800) != 0;
        let candidates = state.head_addrs.iter().copied().filter(|h| {
            if name == "find_not_func" {
                func_containing(state, *h).is_none()
            } else {
                true
            }
        });
        let hit = if down {
            candidates.filter(|h| *h > a1).min()
        } else {
            candidates.filter(|h| *h < a1).max()
        };
        return match hit {
            Some(ea) => generic_ok(ea, ""),
            None => "ok -1".to_string(),
        };
    }
    if name.starts_with("is_") || name.starts_with("has_") {
        return generic_ok(generic_is_value(state, &name, a1, a2), "");
    }
    if name.contains("inf_") || name.starts_with("inf_") {
        let value = if name.contains("64bit") {
            state.is64 as u64
        } else if name.contains("32bit") {
            (!state.is64) as u64
        } else if name.contains("is_be") || name.contains("wide_high") {
            state.is_be as u64
        } else if name.contains("min_ea")
            || name.contains("omina")
            || name.contains("privrange_start")
        {
            state.min_ea
        } else if name.contains("max_ea") || name.contains("omax") || name.contains("privrange_end")
        {
            state.max_ea
        } else if name.contains("start_ip") || name.contains("start_ea") || name.contains("main_ea")
        {
            state.entry_ea
        } else if name.contains("imagebase") || name.contains("baseaddr") {
            state.min_ea
        } else if name.contains("lflags") {
            lflags(state)
        } else {
            0
        };
        return generic_addr_ok(value);
    }
    if name.contains("seg") {
        return generic_seg_reply(state, &name, a1);
    }
    if name.contains("func") || name.contains("fchunk") {
        return generic_func_reply(state, &name, a1, a2);
    }
    if (name.contains("xref") || name.contains("cref") || name.contains("dref"))
        && !name.contains("blk")
        && !name.contains("show")
        && !name.starts_with("gl_")
        && name != "op_adds_xrefs"
        && name != "xrefchar"
    {
        let from_side = !name.contains("_to");
        let next = name.contains("next");
        let mut vals: Vec<u64> = state
            .xrefs
            .iter()
            .filter(|(_, _, ty)| {
                if name.contains("cref") {
                    *ty != 0
                } else if name.contains("dref") {
                    *ty == 0
                } else {
                    true
                }
            })
            .filter_map(|(f, t, _)| {
                if from_side {
                    (*f == a1).then_some(*t)
                } else {
                    (*t == a1).then_some(*f)
                }
            })
            .collect();
        vals.sort_unstable();
        vals.dedup();
        if name.contains("qty") || name.contains("count") {
            return generic_ok(vals.len() as u64, "");
        }
        if name.contains("shift") {
            return generic_ok(0, "");
        }
        let cur = a2 as u64;
        let value = if next {
            vals.iter()
                .copied()
                .filter(|v| *v > cur)
                .min()
                .unwrap_or(BADADDR)
        } else {
            vals.first().copied().unwrap_or(BADADDR)
        };
        return generic_addr_ok(value);
    }
    if name.contains("head") {
        let value = if name.contains("next") {
            state
                .head_addrs
                .iter()
                .copied()
                .filter(|h| *h > a1)
                .min()
                .unwrap_or(BADADDR)
        } else if name.contains("prev") {
            state
                .head_addrs
                .iter()
                .copied()
                .filter(|h| *h < a1)
                .max()
                .unwrap_or(BADADDR)
        } else if name.contains("item_head") || name.contains("get_head") {
            let idx = state.head_addrs.partition_point(|h| *h <= a1);
            if idx == 0 {
                a1
            } else {
                state.head_addrs[idx - 1]
            }
        } else if state.heads.contains_key(&a1) {
            a1
        } else {
            BADADDR
        };
        return generic_addr_ok(value);
    }
    if name.contains("flag") {
        return generic_ok(
            if state.heads.contains_key(&a1) {
                2048
            } else {
                0
            },
            "",
        );
    }
    if name.contains("operand") {
        let op = usize::try_from(a2).unwrap_or(0);
        let text = state
            .heads
            .get(&a1)
            .and_then(|(_, _, operands)| operand_at(operands, op))
            .unwrap_or("");
        let value = if name.contains("type") {
            operand_type_code(text) as u64
        } else if name.contains("value") || name.contains("imm") {
            parse_operand_int(text).unwrap_or(0) as u64
        } else {
            0
        };
        return generic_ok(value, text);
    }
    if name.contains("item") || name.contains("insn") || name.contains("instr") {
        let (head, (len, mnem, _)) = match head_at_or_containing(state, a1) {
            Some(pair) => pair,
            None => return generic_ok(0, ""),
        };
        if name.contains("size") || name.contains("len") {
            return generic_ok(*len as u64, "");
        }
        if name.contains("end") {
            return generic_ok(head.saturating_add(*len as u64), "");
        }
        if name.contains("mnem") || name.contains("text") {
            return generic_ok(mnem.len() as u64, &single_line(mnem));
        }
        if name.contains("name") {
            return generic_ok(0, &name_for(state, a1));
        }
        return generic_ok(0, "");
    }
    if name.contains("cmt") {
        let text = state.comments.get(&a1).cloned().unwrap_or_default();
        let len = text.len() as u64;
        return generic_ok(len, &text);
    }
    if name.contains("entry") {
        if name.contains("qty") || name.contains("count") {
            return generic_ok(state.func_ranges.len() as u64, "");
        }
        if name == "get_entry_ordinal" {
            let value = usize::try_from(a1)
                .ok()
                .and_then(|i| state.func_ranges.get(i))
                .map(|(start, _, _)| *start)
                .unwrap_or(0);
            return generic_addr_ok(value);
        }
        if name == "get_entry_name" {
            let text = usize::try_from(a1)
                .ok()
                .and_then(|i| state.func_ranges.get(i))
                .or_else(|| state.func_ranges.iter().find(|(start, _, _)| *start == a1))
                .map(|(start, _, func_name)| {
                    state
                        .names
                        .get(start)
                        .filter(|n| !n.is_empty())
                        .cloned()
                        .unwrap_or_else(|| func_name.clone())
                })
                .unwrap_or_default();
            return generic_ok(0, &text);
        }
        if name.contains("next") {
            let value = state
                .func_ranges
                .iter()
                .map(|(start, _, _)| *start)
                .filter(|start| *start > a1)
                .min()
                .unwrap_or(BADADDR);
            return generic_addr_ok(value);
        }
        if name == "get_entry" {
            let value = state
                .func_ranges
                .iter()
                .find(|(start, _, _)| *start == a1)
                .map(|(start, _, _)| *start)
                .or_else(|| {
                    usize::try_from(a1)
                        .ok()
                        .and_then(|i| state.func_ranges.get(i))
                        .map(|(start, _, _)| *start)
                });
            return match value {
                Some(start) => generic_ok(start, ""),
                None => generic_ok_i64(-1, ""),
            };
        }
        if name.contains("by_num") {
            let value = usize::try_from(a1)
                .ok()
                .and_then(|i| state.func_ranges.get(i))
                .map(|(start, _, _)| *start)
                .unwrap_or(0);
            return generic_addr_ok(value);
        }
        if name.contains("num") || name.contains("idx") || name.contains("index") {
            let value = state
                .func_ranges
                .iter()
                .position(|(start, _, _)| *start == a1)
                .map(|i| i as u64)
                .unwrap_or(0);
            return generic_addr_ok(value);
        }
        return generic_ok(0, "");
    }
    if name.contains("name")
        || name.contains("type")
        || name.contains("tinfo")
        || name.starts_with("print_")
    {
        return generic_ok(0, &name_for(state, a1));
    }
    if name.starts_with("find_") || name.starts_with("search_") {
        return "ok -1".to_string();
    }
    "ok 0".to_string()
}

fn api_reply(session: &mut Session, line: &str) -> String {
    let mut parts = line.split_whitespace();
    let _ = parts.next(); // "api"
    match parts.next().unwrap_or("") {
        "get_bytes" => {
            let Some(ea) = parts.next().and_then(parse_hex_addr) else {
                return "ok".to_string();
            };
            let Some(len) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
                return "ok".to_string();
            };
            for (start, data) in &session.state.memory {
                if ea >= *start {
                    let off = ea - *start;
                    if off < data.len() as u64 {
                        let take = len.min(data.len() as u64 - off);
                        if take == 0 {
                            return "ok".to_string();
                        }
                        let slice = &data[off as usize..off as usize + take as usize];
                        let hex: String = slice.iter().map(|b| format!("{b:02x}")).collect();
                        return if hex.is_empty() {
                            "ok".to_string()
                        } else {
                            format!("ok {hex}")
                        };
                    }
                }
            }
            "ok".to_string()
        }
        "ask_yn" => match parts.next().and_then(|s| s.parse::<i64>().ok()) {
            Some(def) => format!("ok {def}"),
            None => "ok 0".to_string(),
        },
        "ask_str" => "ok".to_string(),
        "get_cmt" => {
            let Some(ea) = parts.next().and_then(parse_hex_addr) else {
                return "ok".to_string();
            };
            match session.state.comments.get(&ea) {
                Some(cmt) => {
                    let text = single_line(cmt);
                    if text.is_empty() {
                        "ok".to_string()
                    } else {
                        format!("ok {text}")
                    }
                }
                None => "ok".to_string(),
            }
        }
        "set_name" | "set_func_name" => {
            let is_func = line.split_whitespace().nth(1) == Some("set_func_name");
            let (_, rest) = next_token(line);
            let (_, rest) = next_token(rest);
            let (ea_tok, name) = next_token(rest);
            if let Some(ea) = parse_hex_addr(ea_tok) {
                let renamed = name.to_string();
                if renamed.is_empty() {
                    session.state.names.remove(&ea);
                } else {
                    session.state.names.insert(ea, renamed.clone());
                }
                if let Some(f) = session
                    .state
                    .func_ranges
                    .iter_mut()
                    .find(|(start, end, _)| {
                        if is_func {
                            ea >= *start && ea < *end
                        } else {
                            *start == ea
                        }
                    })
                {
                    f.2 = renamed.clone();
                }
                session.state.pending_renames.push((ea, renamed));
            }
            "ok".to_string()
        }
        "set_cmt" => {
            let (_, rest) = next_token(line);
            let (_, rest) = next_token(rest);
            let (ea_tok, rest) = next_token(rest);
            let (_, text) = next_token(rest);
            if let Some(ea) = parse_hex_addr(ea_tok) {
                let comment = text.to_string();
                if comment.is_empty() {
                    session.state.comments.remove(&ea);
                } else {
                    session.state.comments.insert(ea, comment.clone());
                }
                session.state.pending_comments.push((ea, comment));
            }
            "ok".to_string()
        }
        "insn_len" => {
            match parts
                .next()
                .and_then(parse_hex_addr)
                .and_then(|ea| session.state.heads.get(&ea))
            {
                Some((len, _, _)) => format!("ok {len}"),
                None => "ok 0".to_string(),
            }
        }
        "next_head" => head_reply(session, parts.next(), true),
        "prev_head" => head_reply(session, parts.next(), false),
        "insn_text" => {
            match parts
                .next()
                .and_then(parse_hex_addr)
                .and_then(|ea| session.state.heads.get(&ea))
            {
                Some((_, mnemonic, operands)) => {
                    format!("ok {}\t{}", single_line(mnemonic), single_line(operands))
                }
                None => "ok".to_string(),
            }
        }
        "operand_value" => {
            match (
                parts.next().and_then(parse_hex_addr),
                parts.next().and_then(|s| s.parse::<usize>().ok()),
            ) {
                (Some(ea), Some(op)) => {
                    let value = session
                        .state
                        .heads
                        .get(&ea)
                        .and_then(|(_, _, operands)| operand_at(operands, op))
                        .and_then(parse_operand_int)
                        .unwrap_or(0);
                    format!("ok {value}")
                }
                _ => "ok 0".to_string(),
            }
        }
        "operand_type" => {
            match (
                parts.next().and_then(parse_hex_addr),
                parts.next().and_then(|s| s.parse::<usize>().ok()),
            ) {
                (Some(ea), Some(op)) => {
                    let ty = session
                        .state
                        .heads
                        .get(&ea)
                        .and_then(|(_, _, operands)| operand_at(operands, op))
                        .map(operand_type_code)
                        .unwrap_or(0);
                    format!("ok {ty}")
                }
                _ => "ok 0".to_string(),
            }
        }
        "get_flags" => match parts.next().and_then(parse_hex_addr) {
            Some(ea) if session.state.heads.contains_key(&ea) => "ok 2048".to_string(),
            _ => "ok 0".to_string(),
        },
        "search_bytes" => {
            let ea = parts.next().and_then(parse_hex_addr);
            let pattern = parts.next().and_then(decode_hex_bytes);
            let addr = match (ea, pattern) {
                (Some(ea), Some(pattern)) => search_bytes(session, ea, &pattern),
                _ => None,
            };
            match addr {
                Some(addr) => format!("ok {addr:X}"),
                None => format!("ok {BADADDR}"),
            }
        }
        "search_bytes_mask" => {
            let ea = parts.next().and_then(parse_hex_addr);
            let pattern = parts.next().and_then(decode_hex_bytes);
            let mask = parts.next().and_then(decode_hex_bytes);
            let start = parts.next().and_then(parse_hex_addr);
            let end = parts.next().and_then(parse_hex_addr);
            let addr = match (ea, pattern, mask, start, end) {
                (Some(ea), Some(pattern), Some(mask), Some(start), Some(end)) => {
                    search_bytes_mask(session, ea, &pattern, &mask, start, end)
                }
                _ => None,
            };
            match addr {
                Some(addr) => format!("ok {addr:X}"),
                None => "ok BADADDR".to_string(),
            }
        }
        "del_items" => {
            let ea = parts.next().and_then(parse_hex_addr);
            // Forwarded verbatim; not interpreted (single-item deletion).
            let _flags = parts.next().and_then(|s| s.parse::<i64>().ok());
            match ea {
                Some(ea) if del_items(session, ea) => "ok 1".to_string(),
                _ => "ok 0".to_string(),
            }
        }
        "patch_bytes" => {
            let ea = parts.next().and_then(parse_hex_addr);
            let bytes = parts.next().and_then(decode_hex_bytes);
            let applied = match (ea, bytes) {
                (Some(ea), Some(bytes)) => apply_patch(session, ea, bytes),
                _ => false,
            };
            if applied {
                "ok 1".to_string()
            } else {
                "ok 0".to_string()
            }
        }
        "jumpto" => {
            if let Some(ea) = parts.next().and_then(parse_hex_addr) {
                session.state.cursor_ea = ea;
            }
            "ok".to_string()
        }
        "get_func_attr" => {
            let ea = parts.next().and_then(parse_hex_addr);
            let attr = parts.next().and_then(|s| s.parse::<u32>().ok());
            let func = ea.and_then(|ea| {
                session
                    .state
                    .func_ranges
                    .iter()
                    .find(|(start, end, _)| ea >= *start && ea < *end)
            });
            let value = match attr {
                Some(0) => func.map(|(start, _, _)| *start).unwrap_or(BADADDR),
                Some(1) => func.map(|(_, end, _)| *end).unwrap_or(BADADDR),
                Some(6) => func
                    .map(|(start, end, _)| end.saturating_sub(*start))
                    .unwrap_or(0),
                _ => 0,
            };
            format!("ok {value}")
        }
        "mutate" => {
            let (_, rest) = next_token(line);
            let (_, rest) = next_token(rest);
            let (fname, rest) = next_token(rest);
            let (a1_tok, rest) = next_token(rest);
            let (a2_tok, rest) = next_token(rest);
            let (a3_tok, text) = next_token(rest);
            let a1 = parse_hex_addr(a1_tok).unwrap_or(0);
            let a2 = a2_tok
                .parse::<u64>()
                .ok()
                .map(|v| v as i64)
                .or_else(|| a2_tok.parse::<i64>().ok())
                .unwrap_or(0);
            let a3 = parse_hex_addr(a3_tok).unwrap_or(0);
            mutate_reply(&mut session.state, fname, a1, a2, a3, text)
        }
        "generic" => {
            let fname = parts.next().unwrap_or("");
            let a1 = parts.next().and_then(parse_hex_addr).unwrap_or(0);
            let a2 = parts
                .next()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            generic_reply(&session.state, fname, a1, a2)
        }
        _ => "ok".to_string(),
    }
}

fn func_seed_rows(ctx: &PluginContext) -> Vec<(u64, u64, String)> {
    if !ctx.func_ranges.is_empty() {
        return ctx.func_ranges.clone();
    }
    // Fallback for contexts built without func_ranges: end at the next
    // function symbol, or at the containing segment's end for the last.
    let n = ctx.functions.min(ctx.symbols.len());
    let mut rows: Vec<(u64, u64, String)> = Vec::with_capacity(n);
    for i in 0..n {
        let (start, name) = &ctx.symbols[i];
        let mut end = if i + 1 < n { ctx.symbols[i + 1].0 } else { 0 };
        if end <= *start {
            end = ctx
                .segments
                .iter()
                .find(|(s, e, _, _)| start >= s && start < e)
                .map(|(_, e, _, _)| *e)
                .unwrap_or(*start);
        }
        rows.push((*start, end, name.clone()));
    }
    rows
}

/// IDA `PLFM_*` processor id (idp.hpp processor ids) for a DC isa
/// id (`crate::isa::names` registry ids, which `PluginContext::isa`
/// copies from `Database::isa`). IDA has no separate AArch64 id: the
/// ARM module (13) covers AArch32/AArch64 subtypes. Unknown isa ids
/// (e.g. loongarch, for which IDA 9.x defines no `PLFM_*`) return
/// None and the caller falls back to 0 = `PLFM_386`, the shim's
/// zeroed `PH.id` default.
fn plfm_for_isa(isa: &str) -> Option<i32> {
    let s = isa.trim().to_lowercase();
    let v = if matches!(s.as_str(), "x86_64" | "i386" | "i8086" | "x86") {
        Some(0) // PLFM_386
    } else if matches!(
        s.as_str(),
        "aarch64" | "aarch64be" | "aarch32" | "aarch32be"
    ) || s.starts_with("arm")
    {
        Some(13) // PLFM_ARM (incl. AArch64 subtypes)
    } else if s.starts_with("ppc") || s.starts_with("powerpc") {
        Some(15) // PLFM_PPC
    } else if s.contains("mips") || s.starts_with("mdmx") {
        Some(12) // PLFM_MIPS
    } else if s.starts_with("sparc") {
        Some(23) // PLFM_SPARC
    } else if matches!(s.as_str(), "rv32" | "rv64") || s.starts_with("riscv") {
        Some(72) // PLFM_RISCV
    } else if s.starts_with("superh") || s.starts_with("sh4") {
        Some(18) // PLFM_SH
    } else if s.starts_with("mc68k") || s.starts_with("m68k") || s == "68000" {
        Some(7) // PLFM_68K
    } else if s == "6502" {
        Some(5) // PLFM_6502
    } else if s == "6800" {
        Some(9) // PLFM_6800
    } else if matches!(s.as_str(), "z80" | "8085" | "8080") {
        Some(1) // PLFM_Z80 (8085 grouped here by IDA)
    } else if s == "8051" {
        Some(3) // PLFM_8051
    } else if s.starts_with("avr") {
        Some(20) // PLFM_AVR
    } else if s.starts_with("pic") {
        Some(69) // PLFM_PIC16 (DC `pic` is PIC16)
    } else if s.starts_with("msp430") {
        Some(58) // PLFM_MSP430
    } else if s.starts_with("s390") {
        Some(70) // PLFM_S390
    } else if s.starts_with("alpha") {
        Some(24) // PLFM_ALPHA
    } else if s.starts_with("hppa") {
        Some(25) // PLFM_HPPA
    } else if s.starts_with("pdp11") {
        Some(6) // PLFM_PDP
    } else if s == "ia64" {
        Some(31) // PLFM_IA64
    } else if s == "i960" {
        Some(32) // PLFM_I960
    } else if s == "arc" {
        Some(63) // PLFM_ARC
    } else if s.starts_with("xtensa") {
        Some(71) // PLFM_XTENSA
    } else if s.starts_with("m16c") {
        Some(62) // PLFM_M16C
    } else if s == "cr16" {
        Some(52) // PLFM_CR16
    } else if s.starts_with("m32r") {
        Some(37) // PLFM_M32R
    } else if s.starts_with("mn102") {
        Some(53) // PLFM_MN102L00
    } else if s.starts_with("v850") {
        Some(55) // PLFM_NEC_V850X
    } else if s.starts_with("tricore") {
        Some(27) // PLFM_TRICORE
    } else if s.starts_with("hexagon") {
        Some(78) // PLFM_QDSP6
    } else if s == "wasm" {
        Some(75) // PLFM_WASM
    } else if s == "dalvik" {
        Some(60) // PLFM_DALVIK
    } else if s == "spu" {
        Some(59) // PLFM_SPU
    } else if s == "jvm" {
        Some(8) // PLFM_JAVA
    } else if s == "cil" {
        Some(19) // PLFM_NET
    } else {
        None
    };
    v
}

/// `PLFM_*` id for a plugin context: from the isa id first, then
/// the human arch name (`Database::arch`, e.g. "PowerPC ..."),
/// else 0 (`PLFM_386`) - the documented unknown-arch fallback.
fn plfm_id_for_ctx(ctx: &PluginContext) -> i32 {
    if let Some(id) = plfm_for_isa(&ctx.isa) {
        return id;
    }
    let arch = ctx.arch.to_lowercase();
    let by_arch = if arch.contains("powerpc") || arch.contains("ppc") {
        Some(15)
    } else if arch.contains("aarch64") || arch.contains("aarch32") || arch.contains("arm") {
        Some(13)
    } else if arch.contains("mips") {
        Some(12)
    } else if arch.contains("risc-v") || arch.contains("riscv") {
        Some(72)
    } else if arch.contains("sparc") {
        Some(23)
    } else if arch.contains("x86") || arch.contains("metapc") || arch.contains("intel") {
        Some(0)
    } else {
        None
    };
    by_arch.unwrap_or(0)
}

fn collect_logs(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| l.strip_prefix("log "))
        .map(|s| s.to_string())
        .collect()
}

impl IdaPlugin for WinePlugin {
    fn wanted_name(&self) -> &str {
        &self.name
    }
    fn version(&self) -> &str {
        &self.version
    }
    fn flags(&self) -> u32 {
        self.flags
    }
    fn init(&mut self, ctx: &PluginContext) -> PluginDecision {
        // EA32 guard: with the 32-bit-ea shim selected, any segment
        // reaching 4 GiB (or a db max past it) loses its top bits in
        // the shim. Warn through the init-log channel instead of
        // truncating silently; seeding itself is unchanged (the
        // shim's internal tables stay 64-bit, only exported EA
        // params/returns narrow).
        if self.ea32
            && (ctx.dbinfo.3 > 0x1_0000_0000
                || ctx
                    .segments
                    .iter()
                    .any(|(start, end, _, _)| *start >= 0x1_0000_0000 || *end > 0x1_0000_0000))
        {
            let warning = format!(
                "[Wine] EA32 shim (ida.exe) selected but the database reaches {:#x} (>= 4 GiB); \
                 EA values at or above 2^32 will be truncated in the shim",
                ctx.dbinfo.3
            );
            if let Ok(mut guard) = self.init_logs.lock() {
                guard.push(warning);
            }
        }
        let mut borrowed = self.session.borrow_mut();
        let Some(session) = borrowed.as_mut() else {
            return PluginDecision::Unload;
        };
        session.state.memory = ctx.memory.clone();
        session.state.comments = ctx.comments.iter().cloned().collect();
        session.state.heads = ctx
            .heads
            .iter()
            .map(|(addr, len, mnemonic, operands)| {
                (*addr, (*len, mnemonic.clone(), operands.clone()))
            })
            .collect();
        session.state.head_addrs = session.state.heads.keys().copied().collect();
        session.state.head_addrs.sort_unstable();
        session.state.pseudocode = ctx.pseudocode.iter().cloned().collect();
        session.state.pseudo_addrs = session.state.pseudocode.keys().copied().collect();
        session.state.microcode = ctx.microcode.iter().cloned().collect();
        session.state.microcode_addrs = session.state.microcode.keys().copied().collect();
        session.state.microcode_addrs.sort_unstable();
        session.state.pseudo_addrs.sort_unstable();
        session.state.segments = ctx.segments.clone();
        session.state.names = ctx.symbols.iter().cloned().collect();
        session.state.is64 = ctx.dbinfo.0;
        session.state.is_be = ctx.dbinfo.1;
        session.state.min_ea = ctx.dbinfo.2;
        session.state.max_ea = ctx.dbinfo.3;
        session.state.entry_ea = ctx.dbinfo.4;
        session.state.xrefs = ctx
            .xrefs
            .iter()
            .map(|(f, t, ty)| (*f, *t, i64::from(*ty)))
            .collect();
        session.state.pending_renames.clear();
        session.state.pending_comments.clear();
        session.state.pending_patches.clear();
        session.state.pending_mutations.clear();
        // Seed cursor/dbinfo/segments/xrefs/functions before init
        // (plugin init may call get_bytes/get_cmt and friends via `api`).
        if send_line(session, &format!("cursor {:X}", ctx.cursor_ea)).is_err() {
            return PluginDecision::Unload;
        }
        let (is64, is_be, min_ea, max_ea, entry) = ctx.dbinfo;
        if send_line(
            session,
            &format!(
                "dbinfo {} {} {min_ea:X} {max_ea:X} {entry:X}",
                is64 as u8, is_be as u8
            ),
        )
        .is_err()
        {
            return PluginDecision::Unload;
        }
        // Seed PH.id (PLFM_*) before init: PPC-gated plugins return
        // NULL from init() unless PH.id == PLFM_PPC (15).
        if send_line(session, &format!("phid {}", plfm_id_for_ctx(ctx))).is_err() {
            return PluginDecision::Unload;
        }
        for (start, end, perm, name) in &ctx.segments {
            if send_line(
                session,
                &format!("seg {start:X} {end:X} {perm} {}", single_line(name)),
            )
            .is_err()
            {
                return PluginDecision::Unload;
            }
        }
        for (from, to, ty) in &ctx.xrefs {
            if send_line(session, &format!("xref {from:X} {to:X} {ty}")).is_err() {
                return PluginDecision::Unload;
            }
        }
        let funcs = func_seed_rows(ctx);
        session.state.func_ranges = funcs.clone();
        for (start, end, name) in &funcs {
            if send_line(
                session,
                &format!("func {start:X} {end:X} {}", single_line(name)),
            )
            .is_err()
            {
                return PluginDecision::Unload;
            }
        }
        // Seed the shim's name table first (plugin init may call get_name).
        if send_line(session, &format!("names {}", ctx.symbols.len())).is_err() {
            return PluginDecision::Unload;
        }
        for (addr, name) in &ctx.symbols {
            let _ = send_line(session, &format!("{addr:X} {name}"));
        }
        match read_until(session, "names-ok", Duration::from_secs(30)) {
            Ok(_) => {}
            Err(_) => return PluginDecision::Unload,
        }
        if send_line(session, "init").is_err() {
            return PluginDecision::Unload;
        }
        match read_until(session, "init-result", Duration::from_secs(60)) {
            Ok(lines) => {
                let logs = collect_logs(&lines);
                if !logs.is_empty() {
                    if let Ok(mut guard) = self.init_logs.lock() {
                        guard.extend(logs);
                    }
                }
                let rc = lines
                    .last()
                    .and_then(|l| l.split_whitespace().last())
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(-1);
                if rc == 0 {
                    PluginDecision::Keep
                } else {
                    PluginDecision::Unload
                }
            }
            Err(_) => PluginDecision::Unload,
        }
    }
    fn take_logs(&mut self) -> Vec<String> {
        self.init_logs
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }
    fn run(&mut self, log: &mut dyn FnMut(String)) {
        let mut borrowed = self.session.borrow_mut();
        let Some(session) = borrowed.as_mut() else {
            log("[Wine] no live shim session".to_string());
            return;
        };
        if send_line(session, "run 0").is_err() {
            log("[Wine] shim write failed".to_string());
            return;
        }
        match read_until(session, "ran", Duration::from_secs(60)) {
            Ok(lines) => {
                for l in collect_logs(&lines) {
                    log(l);
                }
            }
            Err(e) => log(format!("[Wine] run failed: {e}")),
        }
    }
    fn term(&mut self) {
        let mut borrowed = self.session.borrow_mut();
        if let Some(session) = borrowed.as_mut() {
            let _ = send_line(session, "term");
            let _ = read_until(session, "termed", Duration::from_secs(10));
            let _ = send_line(session, "quit");
        }
        if let Some(mut session) = borrowed.take() {
            let _ = session.child.kill();
            let _ = session.child.wait();
        }
    }
}

impl HexRaysPlugin for WinePlugin {
    fn agree(&self, _ctx: &PluginContext) -> bool {
        true
    }
    fn decompile_hook(&self, func_name: &str, lines: &mut Vec<PseudoLine>) -> HookOutcome {
        let mut borrowed = self.session.borrow_mut();
        let Some(session) = borrowed.as_mut() else {
            return HookOutcome::Continue;
        };
        if send_line(session, &format!("decompile {func_name}")).is_err() {
            return HookOutcome::Continue;
        }
        for line in lines.iter() {
            if send_line(session, &line.plain()).is_err() {
                return HookOutcome::Continue;
            }
        }
        if send_line(session, ".").is_err() {
            return HookOutcome::Continue;
        }
        match read_until(session, "decompile-done", Duration::from_secs(60)) {
            Ok(resp) => {
                let start = resp.iter().position(|l| l == "decompile-lines");
                let Some(start) = start else {
                    return HookOutcome::Continue;
                };
                let end = resp.len().saturating_sub(1);
                if end <= start + 1 {
                    return HookOutcome::Continue;
                }
                let new_lines: Vec<PseudoLine> = resp[start + 1..end]
                    .iter()
                    .map(|raw| {
                        let indent = raw.chars().take_while(|c| *c == ' ').count() / 2;
                        PseudoLine::new(indent.min(255) as u8, raw.trim_start().to_string(), None)
                    })
                    .collect();
                let plain_old: Vec<String> = lines.iter().map(|l| l.plain()).collect();
                let plain_new: Vec<String> = new_lines.iter().map(|l| l.plain()).collect();
                if plain_new.is_empty() || plain_new == plain_old {
                    HookOutcome::Continue
                } else {
                    // Preserve addresses by position where possible.
                    let addrs: Vec<Option<u64>> = lines.iter().map(|l| l.addr).collect();
                    let mut merged = new_lines;
                    for (i, l) in merged.iter_mut().enumerate() {
                        l.addr = addrs.get(i).copied().flatten();
                    }
                    *lines = merged;
                    HookOutcome::Modified
                }
            }
            Err(_) => HookOutcome::Continue,
        }
    }
}

impl Drop for WinePlugin {
    fn drop(&mut self) {
        let mut borrowed = self.session.borrow_mut();
        if let Some(mut session) = borrowed.take() {
            let _ = session.child.kill();
            let _ = session.child.wait();
        }
    }
}

pub fn shim_candidates() -> Vec<std::path::PathBuf> {
    // EA64 candidates first (historical order), then the EA32 ones;
    // `find_shim` picks the list for the plugin's selected kind.
    let mut v = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            v.push(dir.join("tools/wine-ida-shim/build/ida64.exe"));
        }
    }
    v.push(std::path::PathBuf::from(
        "tools/wine-ida-shim/build/ida64.exe",
    ));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            v.push(dir.join("tools/wine-ida-shim/build/ida.exe"));
        }
    }
    v.push(std::path::PathBuf::from(
        "tools/wine-ida-shim/build/ida.exe",
    ));
    v
}
