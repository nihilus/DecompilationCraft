//! The egui application: IDA/Ghidra layout (menu + toolbar, Functions /
//! Imports / Strings dock, central Pseudocode-A / IDA View-A / Hex View
//! tabs, Data Type Manager + debugger dock, Output window, status bar).
//! All state transitions (select function, jump, rename, backend switch,
//! debugger steps) live here; views are thin renderers over `Database`.

use crate::debugger::{DebugEvent, Debugger, Registers, WatchKind};
use crate::desktop;
use crate::model::{Database, InstrKind, PseudoLine, Segment};
use crate::plugins::{PluginContext, PluginHost};
use crate::pseudocode::{TokKind, tokenize};
use crate::settings::Settings;
use crate::theme::{Palette, apply_theme};
use eframe::egui;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Pseudocode,
    Listing,
    Hex,
    Ssa,
}

impl View {
    fn as_str(self) -> &'static str {
        match self {
            View::Pseudocode => "pseudocode",
            View::Listing => "listing",
            View::Hex => "hex",
            View::Ssa => "ssa",
        }
    }

    fn from_name(name: &str) -> Self {
        match name {
            "listing" => View::Listing,
            "hex" => View::Hex,
            "ssa" => View::Ssa,
            _ => View::Pseudocode,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftTab {
    Functions,
    Imports,
    Strings,
    Xrefs,
}

enum Dialog {
    Jump {
        input: String,
    },
    Find {
        input: String,
    },
    FindBytes {
        input: String,
        ascii: bool,
        error: String,
    },
    Patch {
        addr: String,
        hex: String,
        error: String,
    },
    EditMemory {
        addr: String,
        data: String,
        error: String,
    },
    Rename {
        func_addr: u64,
        original: String,
        input: String,
        is_function: bool,
    },
    Retype {
        func_addr: u64,
        var: String,
        input: String,
    },
    ConnectGdb {
        addr: String,
        arch: String,
        launch_cmd: String,
    },
    AttachPid {
        input: String,
    },
    AssemblerOverride {
        input: String,
    },
    About,
    Plugins,
}

// IDA fl_/dr_ cross-reference type codes, matching the scripting hosts.
const XREF_CODE_CALL: u64 = 17;
const XREF_CODE_COND_JUMP: u64 = 18;
const XREF_CODE_JUMP: u64 = 19;
const XREF_CODE_FLOW: u64 = 20;
const XREF_DATA_READ: u64 = 3;

/// One cross-reference row shown in the Xrefs dock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrefEntry {
    pub frm: u64,
    pub to: u64,
    pub ty: u64,
    pub iscode: bool,
}

fn code_xref_type(kind: InstrKind) -> u64 {
    match kind {
        InstrKind::Call => XREF_CODE_CALL,
        InstrKind::Jump => XREF_CODE_JUMP,
        InstrKind::CondJump => XREF_CODE_COND_JUMP,
        _ => XREF_CODE_FLOW,
    }
}

fn xref_kind_label(entry: &XrefEntry) -> &'static str {
    if entry.iscode {
        match entry.ty {
            XREF_CODE_CALL => "call",
            XREF_CODE_COND_JUMP => "cond jump",
            XREF_CODE_JUMP => "jump",
            XREF_CODE_FLOW => "flow",
            _ => "code",
        }
    } else if entry.ty == XREF_DATA_READ {
        "data read"
    } else {
        "data"
    }
}

fn push_xref(out: &mut Vec<XrefEntry>, entry: XrefEntry) {
    if !out.contains(&entry) {
        out.push(entry);
    }
}

/// Cross-references to `addr` from decoded instructions plus script-added
/// `Database::extra_xrefs`.
pub fn xrefs_to(db: &Database, addr: u64) -> Vec<XrefEntry> {
    let mut refs = Vec::new();
    for func in &db.functions {
        for ins in &func.instructions {
            if ins.target == Some(addr) {
                push_xref(
                    &mut refs,
                    XrefEntry {
                        frm: ins.addr,
                        to: addr,
                        ty: code_xref_type(ins.kind),
                        iscode: true,
                    },
                );
            }
            if ins.rip_target == Some(addr) {
                push_xref(
                    &mut refs,
                    XrefEntry {
                        frm: ins.addr,
                        to: addr,
                        ty: XREF_DATA_READ,
                        iscode: false,
                    },
                );
            }
        }
    }
    for extra in &db.extra_xrefs {
        if extra.to == addr {
            push_xref(
                &mut refs,
                XrefEntry {
                    frm: extra.frm,
                    to: extra.to,
                    ty: extra.ty,
                    iscode: extra.iscode,
                },
            );
        }
    }
    refs.sort_by_key(|r| (r.frm, r.to, r.ty, r.iscode));
    refs
}

/// Cross-references from one instruction/address `addr`: decoded
/// instruction targets plus script-added `Database::extra_xrefs`.
pub fn xrefs_from(db: &Database, addr: u64) -> Vec<XrefEntry> {
    let mut refs = Vec::new();
    if let Some(ins) = db
        .functions
        .iter()
        .flat_map(|f| f.instructions.iter())
        .find(|ins| ins.addr == addr)
    {
        if let Some(target) = ins.target {
            push_xref(
                &mut refs,
                XrefEntry {
                    frm: addr,
                    to: target,
                    ty: code_xref_type(ins.kind),
                    iscode: true,
                },
            );
        }
        if let Some(target) = ins.rip_target {
            push_xref(
                &mut refs,
                XrefEntry {
                    frm: addr,
                    to: target,
                    ty: XREF_DATA_READ,
                    iscode: false,
                },
            );
        }
    }
    for extra in &db.extra_xrefs {
        if extra.frm == addr {
            push_xref(
                &mut refs,
                XrefEntry {
                    frm: extra.frm,
                    to: extra.to,
                    ty: extra.ty,
                    iscode: extra.iscode,
                },
            );
        }
    }
    refs.sort_by_key(|r| (r.frm, r.to, r.ty, r.iscode));
    refs
}

/// Outgoing cross-references from every instruction in the function that
/// starts at `func_addr` (plus extra xrefs inside the function range).
pub fn xrefs_from_function(db: &Database, func_addr: u64) -> Vec<XrefEntry> {
    let Some(func) = db.functions.iter().find(|f| f.addr == func_addr) else {
        return xrefs_from(db, func_addr);
    };
    let mut refs = Vec::new();
    for ins in &func.instructions {
        if let Some(target) = ins.target {
            push_xref(
                &mut refs,
                XrefEntry {
                    frm: ins.addr,
                    to: target,
                    ty: code_xref_type(ins.kind),
                    iscode: true,
                },
            );
        }
        if let Some(target) = ins.rip_target {
            push_xref(
                &mut refs,
                XrefEntry {
                    frm: ins.addr,
                    to: target,
                    ty: XREF_DATA_READ,
                    iscode: false,
                },
            );
        }
    }
    for extra in &db.extra_xrefs {
        if extra.frm >= func.addr && extra.frm < func.end {
            push_xref(
                &mut refs,
                XrefEntry {
                    frm: extra.frm,
                    to: extra.to,
                    ty: extra.ty,
                    iscode: extra.iscode,
                },
            );
        }
    }
    refs.sort_by_key(|r| (r.frm, r.to, r.ty, r.iscode));
    refs
}

fn xrefs_from_target(db: &Database, addr: u64) -> Vec<XrefEntry> {
    if db.functions.iter().any(|f| f.addr == addr) {
        xrefs_from_function(db, addr)
    } else {
        xrefs_from(db, addr)
    }
}

fn xref_row_label(db: &Database, entry: &XrefEntry) -> String {
    let target = db
        .name_for_addr(entry.to)
        .unwrap_or_else(|| Database::sub_name(entry.to));
    format!(
        "0x{:X}  {}  -> 0x{:X}  {}",
        entry.frm,
        xref_kind_label(entry),
        entry.to,
        target
    )
}

fn watch_kind_label(kind: WatchKind) -> &'static str {
    match kind {
        WatchKind::Write => "Write",
        WatchKind::Read => "Read",
        WatchKind::Access => "Access",
        WatchKind::Exec => "Exec",
    }
}

/// Pure formatting helper for the Hex view inspector readout.
///
/// `bytes` starts at the cursor address. Numeric fields use the first
/// 2, 4 or 8 bytes as needed; a field whose bytes are not all present
/// (e.g. the cursor is near the end of a segment) is shown as "—"
/// rather than as a partial value. The `ascii` field is the printable
/// prefix (ASCII graphic characters or space, matching the ASCII
/// column in `hex_view`), up to 16 bytes, in double quotes; it is
/// "—" only when `bytes` is empty.
pub fn inspect_bytes(bytes: &[u8]) -> Vec<(String, String)> {
    const MISSING: &str = "—";
    let u8_s = bytes
        .first()
        .map(|b| format!("0x{b:02X}"))
        .unwrap_or_else(|| MISSING.to_string());
    let u16le_s = bytes
        .get(..2)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(|a| format!("0x{:04X}", u16::from_le_bytes(a)))
        .unwrap_or_else(|| MISSING.to_string());
    let u16be_s = bytes
        .get(..2)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(|a| format!("0x{:04X}", u16::from_be_bytes(a)))
        .unwrap_or_else(|| MISSING.to_string());
    let u32le_s = bytes
        .get(..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(|a| format!("0x{:08X}", u32::from_le_bytes(a)))
        .unwrap_or_else(|| MISSING.to_string());
    let u32be_s = bytes
        .get(..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(|a| format!("0x{:08X}", u32::from_be_bytes(a)))
        .unwrap_or_else(|| MISSING.to_string());
    let u64le_s = bytes
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(|a| format!("0x{:016X}", u64::from_le_bytes(a)))
        .unwrap_or_else(|| MISSING.to_string());
    let u64be_s = bytes
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(|a| format!("0x{:016X}", u64::from_be_bytes(a)))
        .unwrap_or_else(|| MISSING.to_string());
    let f32le_s = bytes
        .get(..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(|a| format!("{:?}", f32::from_le_bytes(a)))
        .unwrap_or_else(|| MISSING.to_string());
    let f64le_s = bytes
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(|a| format!("{:?}", f64::from_le_bytes(a)))
        .unwrap_or_else(|| MISSING.to_string());
    let ascii_s = if bytes.is_empty() {
        MISSING.to_string()
    } else {
        let text: String = bytes
            .iter()
            .take(16)
            .take_while(|&&b| b.is_ascii_graphic() || b == b' ')
            .map(|&b| b as char)
            .collect();
        format!("\"{text}\"")
    };
    vec![
        ("u8".to_string(), u8_s),
        ("u16le".to_string(), u16le_s),
        ("u16be".to_string(), u16be_s),
        ("u32le".to_string(), u32le_s),
        ("u32be".to_string(), u32be_s),
        ("u64le".to_string(), u64le_s),
        ("u64be".to_string(), u64be_s),
        ("f32le".to_string(), f32le_s),
        ("f64le".to_string(), f64le_s),
        ("ascii".to_string(), ascii_s),
    ]
}

pub struct DecompApp {
    db: Database,
    current: usize,
    view: View,
    left_tab: LeftTab,
    fn_filter: String,
    display_lines: Vec<PseudoLine>,
    selected_ident: Option<String>,
    selected_pseudo: Option<usize>,
    selected_disasm: Option<u64>,
    renames: HashMap<String, String>,
    var_renames: HashMap<(u64, String), String>,
    retypes: HashMap<(u64, String), String>,
    output: Vec<String>,
    status: String,
    show_functions: bool,
    show_output: bool,
    show_types: bool,
    backend: String,
    host: PluginHost,
    dialog: Option<Dialog>,
    focus_dialog_once: bool,
    theme: egui::ThemePreference,
    pub system_theme: Option<egui::Theme>,
    syntax: bool,
    att_syntax: bool,
    settings: Settings,
    settings_path: PathBuf,
    settings_save_warned: bool,
    window_size_save_pending: bool,
    window_size_saved_at: Option<f64>,
    modified: bool,
    auto_assembler: Option<String>,
    find_query: String,
    scroll_pseudo: bool,
    scroll_listing: bool,
    hex_scroll_once: bool,
    // Debugger state.
    debugger: Option<Debugger>,
    dbg_regs: Option<Registers>,
    dbg_threads: Vec<i32>,
    dbg_stack: Vec<(u64, u64)>,
    dbg_frames: Vec<(u64, Option<String>)>,
    dbg_status: String,
    dbg_arch: String,
    breakpoints: BTreeSet<u64>,
    bp_conditions: BTreeMap<u64, String>,
    bookmarks: BTreeSet<u64>,
    watch_addr: String,
    watch_kind: WatchKind,
    watch_len: u64,
    reg_edits: HashMap<String, String>,
    // Intents collected while rendering views (applied after the pass).
    pending_rename: Option<String>,
    pending_bp_toggle: Option<u64>,
    pending_ins_click: Option<InstructionRef>,
    pending_hex_addr: Option<u64>,
    pending_recompute: bool,
}

/// Normalize an ISA/arch spelling (`db.isa`, `db.arch`, or the GDB
/// connect dialog's arch field) to the pane's architecture id:
/// `aarch64`, `arm32`, or `x86_64` (the fallback; `Registers` is
/// x86_64-shaped for every other target today).
fn normalize_dbg_arch(raw: &str) -> String {
    let n = raw.trim().to_ascii_lowercase();
    if n.contains("aarch64") || n.contains("arm64") {
        "aarch64".to_string()
    } else if n.contains("aarch32") || n.contains("arm") || n.contains("thumb") {
        "arm32".to_string()
    } else {
        "x86_64".to_string()
    }
}

impl Default for DecompApp {
    fn default() -> Self {
        Self::new()
    }
}

impl DecompApp {
    pub fn new() -> Self {
        Self::with_settings_path(Settings::path_from_env())
    }

    /// Build the app reading and writing persisted settings at `path`
    /// instead of the environment-resolved default (used by tests so a
    /// headless run never touches the user's settings file).
    pub fn with_settings_path(settings_path: PathBuf) -> Self {
        let db = crate::sample::demo_database();
        // Restore persisted settings before the first frame: eframe
        // builds this app (in `run_gui`'s creator closure) before
        // drawing anything, so `apply_theme` already sees the saved
        // theme on frame one.
        let saved = Settings::load(&settings_path);
        let saved_theme = match saved.theme.as_str() {
            "dark" => egui::ThemePreference::Dark,
            "light" => egui::ThemePreference::Light,
            _ => egui::ThemePreference::System,
        };
        let saved_backend = if crate::decompilers::all()
            .iter()
            .any(|b| b.id() == saved.backend)
        {
            saved.backend.clone()
        } else {
            "hexrays".to_string()
        };
        let saved_view = View::from_name(&saved.view);
        let saved_bookmarks: BTreeSet<u64> = saved.bookmarks.iter().copied().collect();
        let mut db = db;
        let auto_assembler = db.assembler.clone();
        saved.apply_assembler_override(&mut db);
        let mut app = Self {
            db,
            current: 0,
            view: saved_view,
            left_tab: LeftTab::Functions,
            fn_filter: String::new(),
            display_lines: Vec::new(),
            selected_ident: None,
            selected_pseudo: None,
            selected_disasm: None,
            renames: HashMap::new(),
            var_renames: HashMap::new(),
            retypes: HashMap::new(),
            output: Vec::new(),
            status: "Ready".to_string(),
            show_functions: saved.show_functions,
            show_output: saved.show_output,
            show_types: saved.show_types,
            backend: saved_backend,
            host: PluginHost::new(),
            dialog: None,
            focus_dialog_once: false,
            theme: saved_theme,
            system_theme: None,
            syntax: saved.syntax,
            att_syntax: saved.att_syntax,
            settings: saved,
            settings_path,
            settings_save_warned: false,
            window_size_save_pending: false,
            window_size_saved_at: None,
            modified: false,
            auto_assembler,
            find_query: String::new(),
            scroll_pseudo: false,
            scroll_listing: false,
            hex_scroll_once: false,
            debugger: None,
            dbg_regs: None,
            dbg_threads: Vec::new(),
            dbg_stack: Vec::new(),
            dbg_frames: Vec::new(),
            dbg_status: "detached".to_string(),
            dbg_arch: String::new(),
            breakpoints: BTreeSet::new(),
            bp_conditions: BTreeMap::new(),
            // Restored bookmarks apply at launch; opening a plain
            // binary keeps them, a .dcproj replaces them (open_project).
            bookmarks: saved_bookmarks,
            watch_addr: String::new(),
            watch_kind: WatchKind::Write,
            watch_len: 4,
            reg_edits: HashMap::new(),
            pending_rename: None,
            pending_bp_toggle: None,
            pending_ins_click: None,
            pending_hex_addr: None,
            pending_recompute: false,
        };
        app.sync_dbg_arch_from_db();
        // Start on check_license: the showcase function.
        if let Some(idx) = app.db.function_by_name("check_license") {
            app.current = idx;
        }
        app.log("[*] Loading processor module for MetaPC (x86-64)...ok");
        app.log("[*] Loading type libraries...ok");
        app.log("[*] Hex-Rays decompiler (look-alike pattern lifter) plugin loaded");
        app.log(&format!(
            "[*] Database '{}' loaded: {} functions, {} segments, {} imports",
            app.db.title,
            app.db.functions.len(),
            app.db.segments.len(),
            app.db.imports.len()
        ));
        for line in crate::plugins::load_default_manifest_dirs(&mut app.host) {
            app.log(&line);
        }
        let ctx = PluginContext::from_db(&app.db);
        let init_msgs = app.host.init_all(&ctx);
        for m in init_msgs {
            app.log(&m);
        }
        for (name, ok) in app.host.agree_all(&ctx) {
            app.log(&format!("[Plugin] {name} agree() -> {ok}"));
        }
        crate::decompilers::options::set_current(app.settings.decompiler_options);
        app.compute_display_lines();
        app.log(&format!(
            "[*] Decompiling {}",
            app.db.functions[app.current].name
        ));
        app
    }

    fn log(&mut self, line: &str) {
        self.output.push(line.to_string());
    }

    /// Sync the persisted-settings struct from live app state (except
    /// window size, which `draw` captures into it directly).
    fn sync_settings(&mut self) {
        self.settings.theme = match self.theme {
            egui::ThemePreference::System => "system".to_string(),
            egui::ThemePreference::Dark => "dark".to_string(),
            egui::ThemePreference::Light => "light".to_string(),
        };
        self.settings.backend = self.backend.clone();
        self.settings.syntax = self.syntax;
        self.settings.att_syntax = self.att_syntax;
        self.settings.view = self.view.as_str().to_string();
        self.settings.show_functions = self.show_functions;
        self.settings.show_output = self.show_output;
        self.settings.show_types = self.show_types;
        self.settings.bookmarks = self.bookmarks.iter().copied().collect();
    }

    /// Sync + write settings now. Called on every settings change
    /// (not only on exit) so a killed window still keeps the change.
    /// Failures never panic; warned about once.
    fn save_settings(&mut self) {
        self.sync_settings();
        self.window_size_save_pending = false;
        // Keep the thread-local decompiler options mirroring the GUI
        // settings so render-time consumers (`PseudoLine::plain` in
        // copy/export paths) see the same values as decompiles done
        // under an explicit scoped guard.
        crate::decompilers::options::set_current(self.settings.decompiler_options);
        match self.settings.save(&self.settings_path) {
            Ok(()) => {}
            Err(e) => {
                if !self.settings_save_warned {
                    self.settings_save_warned = true;
                    eprintln!(
                        "[settings] save failed {}: {e}",
                        self.settings_path.display()
                    );
                }
            }
        }
    }

    fn set_theme(&mut self, theme: egui::ThemePreference) {
        self.theme = theme;
        self.save_settings();
    }

    /// The active theme preference (restored from settings at startup
    /// and updated by the Options > Theme menu).
    pub fn theme_preference(&self) -> egui::ThemePreference {
        self.theme
    }

    /// Whether raw bytes were patched since the last open/save.
    pub fn is_modified(&self) -> bool {
        self.modified
    }

    /// Current cursor address from the listing/hex views.
    pub fn selected_address(&self) -> Option<u64> {
        self.selected_disasm
    }

    /// Current status-bar message.
    pub fn status_message(&self) -> &str {
        &self.status
    }

    /// Name of the currently selected function, when the database has one.
    pub fn current_function_name(&self) -> Option<&str> {
        self.db.functions.get(self.current).map(|f| f.name.as_str())
    }

    /// Raw database bytes at `addr` (empty when no segment contains it).
    pub fn bytes_at(&self, addr: u64, len: usize) -> Vec<u8> {
        self.db.bytes_at(addr, len)
    }

    /// Address the Xrefs dock is currently inspecting: selected cursor,
    /// selected pseudocode line, or the current function entry.
    pub fn xref_target_addr(&self) -> Option<u64> {
        self.selected_disasm
            .or_else(|| {
                self.selected_pseudo
                    .and_then(|idx| self.display_lines.get(idx))
                    .and_then(|line| line.addr)
            })
            .or_else(|| self.db.functions.get(self.current).map(|f| f.addr))
    }

    /// `(to, from)` cross-references for the current xref target.
    pub fn current_xrefs(&self) -> (Vec<XrefEntry>, Vec<XrefEntry>) {
        let Some(addr) = self.xref_target_addr() else {
            return (Vec::new(), Vec::new());
        };
        (xrefs_to(&self.db, addr), xrefs_from_target(&self.db, addr))
    }

    /// Show the Xrefs dock tab, optionally moving the cursor to `addr`.
    pub fn show_xrefs(&mut self, addr: Option<u64>) {
        if let Some(addr) = addr {
            self.selected_disasm = Some(addr);
        }
        self.left_tab = LeftTab::Xrefs;
        self.show_functions = true;
    }

    /// Validate and apply a raw byte patch (same syntax and bounds checks as
    /// MCP `dc_patch_bytes`), then refresh decoded instructions/listing.
    pub fn apply_patch_text(&mut self, addr_text: &str, hex_text: &str) -> Result<usize, String> {
        let addr =
            parse_hex(addr_text).ok_or_else(|| format!("invalid address: {}", addr_text.trim()))?;
        let bytes = crate::mcp::parse_hex_bytes(hex_text)
            .map_err(|(_, msg)| strip_protocol_prefix(&msg, "dc_patch_bytes: "))?;
        let count = bytes.len();
        let outcome = crate::mcp::patch_db_bytes(&mut self.db, addr, &bytes)
            .map_err(|(_, msg)| strip_protocol_prefix(&msg, "dc_patch_bytes: "))?;
        self.refresh_instructions_after_patch(addr, count);
        if outcome.changed {
            self.modified = true;
        }
        self.selected_disasm = Some(addr);
        self.selected_pseudo = self
            .display_lines
            .iter()
            .rposition(|line| line.addr.is_some_and(|a| a <= addr));
        self.scroll_listing = true;
        let suffix = if outcome.changed { "" } else { " (unchanged)" };
        self.log(&format!(
            "[*] Patched {count} byte(s) at 0x{addr:X} in {}{suffix}",
            outcome.segment
        ));
        self.status = format!("patched {count} bytes at 0x{addr:X}{suffix}");
        Ok(count)
    }

    /// Search bytes for a hex pattern (or ASCII with `??` wildcards) using
    /// the same parser/matcher as MCP `dc_search_bytes`, then jump to the
    /// first match. Returns the match address, or `None` when not found.
    pub fn find_bytes_text(&mut self, pattern: &str, ascii: bool) -> Result<Option<u64>, String> {
        let hex_pattern = if ascii {
            ascii_pattern_to_hex(pattern)?
        } else {
            pattern.to_string()
        };
        let outcome = crate::mcp::search_db_bytes(&self.db, &hex_pattern, 1)
            .map_err(|msg| strip_protocol_prefix(&msg, "dc_search_bytes: "))?;
        let Some(hit) = outcome.hits.first() else {
            self.status = "bytes not found".to_string();
            return Ok(None);
        };
        let addr = hit.addr;
        let segment = hit.segment.clone();
        self.navigate_to_addr(addr);
        self.log(&format!("[*] Found bytes at 0x{addr:X} ({segment})"));
        self.status = format!("found bytes at 0x{addr:X}");
        Ok(Some(addr))
    }

    fn open_patch_dialog(&mut self) {
        let addr = self
            .selected_disasm
            .or_else(|| self.db.functions.get(self.current).map(|f| f.addr))
            .map(|a| format!("0x{a:X}"))
            .unwrap_or_default();
        self.dialog = Some(Dialog::Patch {
            addr,
            hex: String::new(),
            error: String::new(),
        });
        self.focus_dialog_once = true;
    }

    fn open_find_bytes_dialog(&mut self) {
        self.dialog = Some(Dialog::FindBytes {
            input: String::new(),
            ascii: false,
            error: String::new(),
        });
        self.focus_dialog_once = true;
    }

    fn navigate_to_addr(&mut self, addr: u64) {
        if self.db.function_index_at(addr).is_some() {
            self.jump_to_addr(addr);
            return;
        }
        if self.db.segments.iter().any(|seg| seg.contains(addr)) {
            self.selected_disasm = Some(addr);
            self.selected_pseudo = self
                .display_lines
                .iter()
                .rposition(|line| line.addr.is_some_and(|a| a <= addr));
            self.scroll_listing = true;
            self.log(&format!("[*] Jump to 0x{addr:X}"));
            self.status = format!("0x{addr:X}");
            return;
        }
        self.log(&format!("[!] address 0x{addr:X} is not mapped"));
        self.status = format!("0x{addr:X}: unmapped");
    }

    fn refresh_instructions_after_patch(&mut self, addr: u64, count: usize) {
        let end = addr.saturating_add(count as u64);
        let Some(isa) = crate::isa::by_id(&self.db.isa) else {
            self.compute_display_lines();
            return;
        };
        let Database {
            functions,
            segments,
            ..
        } = &mut self.db;
        for func in functions {
            if func.end <= addr || func.addr >= end {
                continue;
            }
            let old = std::mem::take(&mut func.instructions);
            let mut updated = Vec::with_capacity(old.len());
            for ins in old {
                let ins_end = ins.addr.saturating_add(ins.bytes.len() as u64);
                if !(ins.addr < end && ins_end > addr) {
                    updated.push(ins);
                    continue;
                }
                let raw = segment_bytes(segments, ins.addr, ins.bytes.len());
                if raw.is_empty() {
                    updated.push(ins);
                    continue;
                }
                let decoded = isa.sweep(&raw, ins.addr);
                if decoded.is_empty() {
                    updated.push(ins);
                    continue;
                }
                for mut new_ins in decoded {
                    if new_ins.addr == ins.addr && new_ins.bytes.len() == ins.bytes.len() {
                        new_ins.comment = ins.comment.clone();
                    }
                    updated.push(new_ins);
                }
            }
            func.instructions = updated;
        }
        self.compute_display_lines();
    }

    fn set_view(&mut self, view: View) {
        self.view = view;
        self.save_settings();
    }

    fn apply_assembler_override_input(&mut self, raw: &str) -> bool {
        if !self.settings.set_assembler_override(raw) {
            self.status = format!(
                "assembler override must be printable ASCII (<= {} chars)",
                crate::settings::ASSEMBLER_OVERRIDE_MAX_LEN
            );
            return false;
        }
        self.db.assembler = self
            .settings
            .assembler_override()
            .map(str::to_string)
            .or_else(|| self.auto_assembler.clone());
        let name = self
            .db
            .assembler
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        match self.settings.assembler_override() {
            Some(_) => self.log(&format!("[*] Assembler override: {name}")),
            None => self.log(&format!("[*] Assembler: auto-detected {name}")),
        }
        self.status = format!("assembler: {name}");
        self.save_settings();
        true
    }

    pub fn open_path(&mut self, path: std::path::PathBuf) {
        if path.extension().and_then(|e| e.to_str()) == Some("dcproj") {
            self.open_project(path);
            return;
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                self.log(&format!("[!] {}: {e}", path.display()));
                self.status = format!("open failed: {e}");
                return;
            }
        };
        match crate::formats::load(&bytes, Some(path.clone())) {
            Ok(mut db) => {
                if db.functions.is_empty() {
                    // Keep the views panic-free on function-less images.
                    let addr = db.entry;
                    db.functions.push(crate::model::Function {
                        addr,
                        end: addr,
                        name: crate::model::Database::sub_name(addr),
                        instructions: Vec::new(),
                        pseudo: Vec::new(),
                        prototype: String::new(),
                        debug_locals: Vec::new(),
                        library: None,
                    });
                }
                self.log(&format!(
                    "[*] Loading {} ... {} functions",
                    path.display(),
                    db.functions.len()
                ));
                for m in &db.load_messages {
                    self.log(m);
                }
                self.auto_assembler = db.assembler.clone();
                self.settings.apply_assembler_override(&mut db);
                self.db = db;
                self.modified = false;
                self.log(&format!(
                    "[*] Compiler: {} | Assembler: {} | ABI: {}",
                    self.db.compiler.as_deref().unwrap_or("unknown"),
                    self.db.assembler.as_deref().unwrap_or("unknown"),
                    self.db.calling_convention.as_deref().unwrap_or("unknown")
                ));
                self.renames.clear();
                self.var_renames.clear();
                self.retypes.clear();
                self.breakpoints.clear();
                self.bp_conditions.clear();
                // Bookmarks are settings-persisted addresses and are
                // kept across opens (unlike the per-database state above).
                self.detach_debugger(false);
                self.sync_dbg_arch_from_db();
                // Prefer main, else the entry function, else the first.
                self.current = self
                    .db
                    .function_by_name("main")
                    .or_else(|| self.db.function_index_exact(self.db.entry))
                    .unwrap_or(0);
                self.compute_display_lines();
                let ctx = PluginContext::from_db(&self.db);
                for (name, ok) in self.host.agree_all(&ctx) {
                    self.log(&format!("[Plugin] {name} agree() -> {ok}"));
                }
                self.log(&format!(
                    "[*] Decompiling {}",
                    self.db
                        .functions
                        .get(self.current)
                        .map(|f| f.name.clone())
                        .unwrap_or_default()
                ));
                self.status = format!("loaded {}", path.display());
            }
            Err(e) => {
                self.log(&format!("[!] {}: {e}", path.display()));
                self.status = format!("load failed: {e}");
            }
        }
    }

    pub fn open_project(&mut self, path: std::path::PathBuf) {
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                self.log(&format!("[!] {}: {e}", path.display()));
                self.status = format!("open failed: {e}");
                return;
            }
        };
        match crate::project::load(&text) {
            Ok((mut db, state)) => {
                self.detach_debugger(false);
                self.auto_assembler = db.assembler.clone();
                self.settings.apply_assembler_override(&mut db);
                self.db = db;
                self.modified = false;
                self.sync_dbg_arch_from_db();
                self.view = View::from_name(&state.active_view);
                let selected_function = state.selected_function;
                self.backend = if state.backend.is_empty() {
                    "hexrays".to_string()
                } else {
                    state.backend
                };
                self.current = 0;
                self.renames = state.renames;
                self.var_renames = state.var_renames;
                self.retypes = state.retypes;
                self.breakpoints = state.breakpoints;
                self.bp_conditions.clear();
                self.bookmarks = state.bookmarks;
                self.display_lines.clear();
                self.selected_ident = None;
                self.selected_pseudo = None;
                self.selected_disasm = None;
                self.reg_edits.clear();
                self.dbg_status = "detached".to_string();
                self.log(&format!(
                    "[*] Loaded project {} ({} functions)",
                    path.display(),
                    self.db.functions.len()
                ));
                self.log(&format!(
                    "[*] Compiler: {} | Assembler: {} | ABI: {}",
                    self.db.compiler.as_deref().unwrap_or("unknown"),
                    self.db.assembler.as_deref().unwrap_or("unknown"),
                    self.db.calling_convention.as_deref().unwrap_or("unknown")
                ));
                if !self.db.functions.is_empty() {
                    let start = selected_function
                        .and_then(|addr| self.db.function_index_exact(addr))
                        .unwrap_or(0);
                    self.select_function(start, true);
                } else {
                    self.compute_display_lines();
                }
                self.status = format!("project loaded: {}", path.display());
                // The project just replaced view/backend/bookmarks (all
                // persisted fields); save now like every other change.
                self.save_settings();
            }
            Err(e) => {
                self.log(&format!("[!] project load: {e}"));
                self.status = format!("project load failed: {e}");
            }
        }
    }

    pub fn save_project_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("DecompilationCraft project", &["dcproj"])
            .set_file_name("project.dcproj")
            .save_file()
        else {
            return;
        };
        let state = crate::project::ProjectState {
            backend: self.backend.clone(),
            renames: self.renames.clone(),
            var_renames: self.var_renames.clone(),
            retypes: self.retypes.clone(),
            breakpoints: self.breakpoints.clone(),
            bookmarks: self.bookmarks.clone(),
            active_view: self.view.as_str().to_string(),
            selected_function: self.db.functions.get(self.current).map(|f| f.addr),
        };
        let text = crate::project::save(&self.db, &state);
        match std::fs::write(&path, text) {
            Ok(()) => {
                self.modified = false;
                self.log(&format!("[*] Saved project {}", path.display()));
                self.status = format!("saved {}", path.display());
            }
            Err(e) => {
                self.log(&format!("[!] save failed: {e}"));
                self.status = format!("save failed: {e}");
            }
        }
    }
    fn current_pseudocode_text(&self) -> String {
        export_function_pseudocode_text(&self.display_lines)
    }

    fn all_decompiled_text(&self) -> String {
        let spec = crate::export::backend_export_spec(&self.backend);
        let mut out = String::new();
        out.push_str(&spec.format_header(&format!(
            "{} ({}, {}) backend={}",
            self.db.title, self.db.format, self.db.arch, self.backend
        )));
        out.push('\n');
        for (i, func) in self.db.functions.iter().enumerate() {
            out.push_str(&spec.format_header(&format!("=== {} @ {:#X} ===", func.name, func.addr)));
            let text = if i == self.current {
                export_function_pseudocode_text(&self.display_lines)
            } else {
                let backend = crate::decompilers::by_id(&self.backend);
                let _opts = crate::decompilers::options::scoped(self.settings.decompiler_options);
                let mut lines = backend.decompile(&self.db, func);
                let ctx = PluginContext::from_db(&self.db);
                let _ = self.host.run_hooks(&ctx, &func.name, &mut lines);
                export_function_pseudocode_text(&lines)
            };
            out.push_str(&text);
            if !text.is_empty() {
                out.push('\n');
            }
            out.push('\n');
        }
        out
    }

    fn export_current_decompiled_dialog(&mut self) {
        let spec = crate::export::backend_export_spec(&self.backend);
        let default_name = self
            .db
            .functions
            .get(self.current)
            .map(|f| {
                spec.filename(
                    &f.name
                        .replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_"),
                )
            })
            .unwrap_or_else(|| spec.filename("decompiled"));
        let Some(path) = rfd::FileDialog::new()
            .add_filter(spec.language_name, spec.file_filter)
            .set_file_name(default_name)
            .save_file()
        else {
            return;
        };
        let mut text = String::new();
        if let Some(func) = self.db.functions.get(self.current) {
            text.push_str(&spec.format_header(&format!(
                "{} @ {:#X} ({})",
                func.name, func.addr, spec.language_name
            )));
        }
        text.push_str(&self.current_pseudocode_text());
        match std::fs::write(&path, text) {
            Ok(()) => {
                self.log(&format!(
                    "[*] Exported {} ({}) function to {}",
                    spec.language_name,
                    self.backend,
                    path.display()
                ));
                self.status = format!("exported {}", path.display());
            }
            Err(e) => {
                self.log(&format!("[!] export failed: {e}"));
                self.status = format!("export failed: {e}");
            }
        }
    }

    fn export_all_decompiled_dialog(&mut self) {
        let spec = crate::export::backend_export_spec(&self.backend);
        let Some(path) = rfd::FileDialog::new()
            .add_filter(spec.language_name, spec.file_filter)
            .set_file_name(spec.filename("decompiled_all"))
            .save_file()
        else {
            return;
        };
        let text = self.all_decompiled_text();
        match std::fs::write(&path, text) {
            Ok(()) => {
                self.log(&format!(
                    "[*] Exported {} {} (backend={}) functions to {}",
                    self.db.functions.len(),
                    spec.language_name,
                    self.backend,
                    path.display()
                ));
                self.status = format!("exported {}", path.display());
            }
            Err(e) => {
                self.log(&format!("[!] export failed: {e}"));
                self.status = format!("export failed: {e}");
            }
        }
    }

    fn current_title(&self) -> String {
        match self.db.functions.get(self.current) {
            Some(func) => format!("{} - {}", self.db.title, func.name),
            None => self.db.title.clone(),
        }
    }

    fn current_view_lines(&self) -> Vec<String> {
        let Some(func) = self.db.functions.get(self.current) else {
            return Vec::new();
        };
        match self.view {
            View::Pseudocode => self.display_lines.iter().map(|l| l.plain()).collect(),
            View::Listing => func
                .instructions
                .iter()
                .map(|ins| {
                    let (mnemonic, operands) = if self.att_syntax
                        && matches!(
                            self.db.isa.as_str(),
                            "x86_64" | "i386" | "i486" | "i586" | "pentium"
                        ) {
                        crate::isa::x86_64::to_att_ins(ins)
                    } else {
                        (ins.mnemonic.clone(), ins.operands.clone())
                    };
                    let mut text = if operands.is_empty() {
                        mnemonic
                    } else {
                        format!("{mnemonic} {operands}")
                    };
                    if let Some(comment) = &ins.comment {
                        text.push_str(&format!("  {comment}"));
                    }
                    format!("{:08X}  {:<47} {}", ins.addr, ins.bytes_hex(), text)
                })
                .collect(),
            View::Hex => {
                let Some(seg) = self.db.segments.iter().find(|s| s.contains(func.addr)) else {
                    return Vec::new();
                };
                seg.data
                    .chunks(16)
                    .enumerate()
                    .map(|(row, bytes)| {
                        let base = seg.addr + (row * 16) as u64;
                        let hex = (0..16)
                            .map(|i| match bytes.get(i) {
                                Some(b) => format!("{b:02X}"),
                                None => "  ".to_string(),
                            })
                            .collect::<Vec<_>>()
                            .join(" ");
                        let ascii: String = bytes
                            .iter()
                            .map(|&b| {
                                if b.is_ascii_graphic() || b == b' ' {
                                    b as char
                                } else {
                                    '.'
                                }
                            })
                            .collect();
                        format!("{base:08X}  {hex}  {ascii}")
                    })
                    .collect()
            }
            View::Ssa => crate::decompilers::decompile_ssa_lines(func),
        }
    }

    fn print_current(&mut self) {
        let title = self.current_title();
        let lines = self.current_view_lines();
        let text = lines.join("\n");
        match crate::print::print_text(&title, &text) {
            Ok(()) => {
                self.log(&format!("[*] Printed {title} ({} lines)", lines.len()));
                self.status = format!("printed {title}");
            }
            Err(e) => {
                self.log(&format!("[!] print failed: {e}"));
                self.status = format!("print failed: {e}");
            }
        }
    }

    fn write_pdf_dialog(&mut self, title: &str, lines: &[String], default_name: &str, what: &str) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("PDF document", &["pdf"])
            .set_file_name(default_name)
            .save_file()
        else {
            return;
        };
        match crate::pdf::write_pdf(&path, title, lines) {
            Ok(()) => {
                self.log(&format!("[*] Saved PDF ({what}) to {}", path.display()));
                self.status = format!("saved PDF {}", path.display());
            }
            Err(e) => {
                self.log(&format!("[!] PDF save failed: {e}"));
                self.status = format!("PDF save failed: {e}");
            }
        }
    }

    fn save_pdf_dialog(&mut self) {
        let default_name = self
            .db
            .functions
            .get(self.current)
            .map(|f| {
                format!(
                    "{}.pdf",
                    f.name
                        .replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_")
                )
            })
            .unwrap_or_else(|| "decompiled.pdf".to_string());
        let title = self.current_title();
        let lines = self.current_view_lines();
        self.write_pdf_dialog(&title, &lines, &default_name, &title);
    }

    fn save_pdf_all_dialog(&mut self) {
        let title = format!("{} - all functions", self.db.title);
        let lines: Vec<String> = self
            .all_decompiled_text()
            .lines()
            .map(|l| l.to_string())
            .collect();
        let what = format!("{} functions", self.db.functions.len());
        self.write_pdf_dialog(&title, &lines, "decompiled_all.pdf", &what);
    }

    fn export_bundle_dialog(&mut self) {
        let Some(dir) = rfd::FileDialog::new().pick_folder() else {
            return;
        };
        let spec = crate::export::backend_export_spec(&self.backend);
        let src_path = dir.join(spec.filename("decompiled"));
        let header_path = spec
            .bundle_header_extension
            .map(|ext| dir.join(format!("decompiled.{ext}")));
        let mut ok = true;
        if let Some(ref h_path) = header_path {
            let mut h = spec.format_header(&format!("{} - exported prototypes", self.db.title));
            h.push_str("#pragma once\n\n");
            for func in &self.db.functions {
                let proto = if func.prototype.is_empty() {
                    format!("void {}", func.name)
                } else {
                    func.prototype.clone()
                };
                h.push_str(&proto);
                if !proto.ends_with(';') {
                    h.push_str(";\n");
                } else {
                    h.push('\n');
                }
            }
            if let Err(e) = std::fs::write(&h_path, h) {
                self.log(&format!("[!] export failed: {e}"));
                self.status = format!("export failed: {e}");
                ok = false;
            }
        }
        if ok {
            if let Err(e) = std::fs::write(&src_path, self.all_decompiled_text()) {
                self.log(&format!("[!] export failed: {e}"));
                self.status = format!("export failed: {e}");
                ok = false;
            }
        }
        if ok {
            let what = if header_path.is_some() {
                format!(
                    "{} ({}) header/source bundle",
                    spec.language_name, self.backend
                )
            } else {
                format!(
                    "{} ({}) source (no C header)",
                    spec.language_name, self.backend
                )
            };
            self.log(&format!("[*] Exported {what} to {}", dir.display()));
            self.status = format!("exported {what} to {}", dir.display());
        }
    }

    fn load_header_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter(
                "Header/source",
                &[
                    "h", "hh", "hpp", "hxx", "c", "cpp", "cc", "cxx", "cs", "pas", "pp", "inc",
                    "ads", "ada", "go", "rs",
                ],
            )
            .pick_file()
        else {
            return;
        };
        self.load_header_file(&path);
    }

    /// Apply one header/source file (dispatched by extension) to the
    /// open database, log the parser's summary lines, and refresh the
    /// pseudocode view the same way `run_idc_dialog` does. The parsers
    /// also push their lines into `db.load_messages`; logging the
    /// returned lines here is what surfaces them (the C parser's
    /// summary line is not among the pushed ones).
    fn load_header_file(&mut self, path: &Path) {
        match apply_header_file(&mut self.db, path) {
            Ok(msgs) => {
                for m in &msgs {
                    self.log(m);
                }
                self.compute_display_lines();
                self.status = format!("header loaded: {}", path.display());
            }
            Err(e) => {
                self.log(&format!("[!] header {}: {e}", path.display()));
                self.status = format!("header failed: {e}");
            }
        }
    }

    fn run_idc_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("IDC script", &["idc"])
            .pick_file()
        else {
            return;
        };
        let source = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                self.log(&format!("[!] IDC {}: {e}", path.display()));
                self.status = format!("IDC failed: {e}");
                return;
            }
        };
        let (result, lines, renames, comments) = {
            let mut host = crate::idc_host::DatabaseIdcHost::new(&mut self.db);
            let (result, lines) = crate::idc::run_script_capturing(&source, &mut host);
            let renames = std::mem::take(&mut host.renames);
            let comments = std::mem::take(&mut host.comments);
            (result, lines, renames, comments)
        };
        for line in &lines {
            self.log(line);
        }
        crate::idc_host::apply_recorded_changes(&mut self.db, &renames, &comments);
        self.compute_display_lines();
        match result {
            Ok(value) => {
                self.log(&format!(
                    "[IDC] {} -> {}",
                    path.display(),
                    crate::idc_host::format_value(&value)
                ));
                self.status = format!("IDC {} done", path.display());
            }
            Err(e) => {
                self.log(&format!("[!] IDC {}: {e}", path.display()));
                self.status = format!("IDC failed: {e}");
            }
        }
    }

    fn compute_display_lines(&mut self) {
        let Some(func) = self.db.functions.get(self.current).cloned() else {
            self.display_lines = Vec::new();
            return;
        };
        let backend = crate::decompilers::by_id(&self.backend);
        let _opts = crate::decompilers::options::scoped(self.settings.decompiler_options);
        let mut lines = backend.decompile(&self.db, &func);
        let ctx = PluginContext::from_db(&self.db);
        let msgs = self.host.run_hooks(&ctx, &func.name, &mut lines);
        self.output.extend(msgs);
        self.display_lines = lines;
    }

    fn display_name(&self, func: &crate::model::Function) -> String {
        self.renames
            .get(&func.name)
            .cloned()
            .unwrap_or_else(|| func.name.clone())
    }

    fn token_display(&self, func_addr: u64, original: &str, call: bool) -> String {
        if call {
            if let Some(r) = self.renames.get(original) {
                return r.clone();
            }
        }
        if let Some(r) = self.var_renames.get(&(func_addr, original.to_string())) {
            return r.clone();
        }
        if let Some(r) = self.renames.get(original) {
            return r.clone();
        }
        original.to_string()
    }

    fn select_function(&mut self, idx: usize, log_it: bool) {
        if idx >= self.db.functions.len() {
            return;
        }
        self.current = idx;
        self.selected_ident = None;
        self.selected_pseudo = None;
        self.compute_display_lines();
        if log_it {
            self.log(&format!(
                "[*] Decompiling {}",
                self.display_name(&self.db.functions[idx].clone())
            ));
        }
        self.status = format!(
            "{} @ 0x{:X}",
            self.display_name(&self.db.functions[idx].clone()),
            self.db.functions[idx].addr
        );
    }

    fn jump_to_addr(&mut self, addr: u64) {
        let Some(idx) = self.db.function_index_at(addr) else {
            self.log(&format!("[!] address 0x{addr:X} is not in any function"));
            self.status = format!("0x{addr:X}: no function");
            return;
        };
        self.current = idx;
        self.compute_display_lines();
        self.selected_disasm = Some(addr);
        self.selected_pseudo = self
            .display_lines
            .iter()
            .rposition(|l| l.addr.is_some_and(|a| a <= addr));
        self.scroll_pseudo = true;
        self.scroll_listing = true;
        self.log(&format!(
            "[*] Jump to 0x{addr:X} in {}",
            self.db.functions[idx].name
        ));
    }

    fn decompile_current(&mut self) {
        let name = self.db.functions[self.current].name.clone();
        self.compute_display_lines();
        self.log(&format!("[*] Decompiling {name}"));
        self.log(&format!(
            "[*] {name}: {} pseudocode lines restored",
            self.display_lines.len()
        ));
        self.status = format!("decompiled {name}");
    }

    fn switch_backend(&mut self, id: &str) {
        if self.backend == id {
            return;
        }
        self.backend = id.to_string();
        self.compute_display_lines();
        let name = crate::decompilers::by_id(id).name().to_string();
        self.log(&format!("[*] Decompiler backend: {name}"));
        self.status = format!("backend {name}");
        self.save_settings();
    }

    fn set_dbg_arch(&mut self, arch: String) {
        if self.dbg_arch != arch {
            self.dbg_arch = arch;
            self.reg_edits.clear();
        }
    }

    fn sync_dbg_arch_from_db(&mut self) {
        let arch = normalize_dbg_arch(&format!("{} {}", self.db.isa, self.db.arch));
        self.set_dbg_arch(arch);
    }

    fn detach_debugger(&mut self, log_it: bool) {
        if let Some(mut d) = self.debugger.take() {
            d.detach();
        }
        self.dbg_regs = None;
        self.dbg_threads.clear();
        self.dbg_stack.clear();
        self.dbg_frames.clear();
        if log_it {
            self.log("[debug] detached");
        }
        self.dbg_status = "detached".to_string();
    }

    fn refresh_debugger_state(&mut self) {
        let has = self.debugger.is_some();
        if !has {
            self.dbg_regs = None;
            self.dbg_threads.clear();
            self.dbg_stack.clear();
            self.dbg_frames.clear();
            return;
        }
        let exited = self.debugger.as_ref().and_then(|d| d.exited);
        if let Some(code) = exited {
            self.dbg_status = format!("exited {code}");
            self.dbg_regs = None;
            self.dbg_threads.clear();
            self.dbg_stack.clear();
            self.dbg_frames.clear();
            return;
        }
        if let Some(d) = self.debugger.as_mut() {
            self.dbg_threads = d.threads();
            self.dbg_regs = d.registers().ok();
            self.dbg_stack = d.stack(16);
        }
        let bias = self.debugger.as_ref().map(|d| d.load_bias).unwrap_or(0);
        let frames = if let Some(d) = self.debugger.as_mut() {
            let db = &self.db;
            let renames = &self.renames;
            let is_x86_64 =
                db.isa == "x86_64" || db.arch.contains("x86") || db.arch.contains("amd64");
            d.call_stack_with(
                64,
                |pc| {
                    if is_x86_64 {
                        crate::debugger::dwarf_cfa_rule_at(db, pc, bias)
                    } else {
                        None
                    }
                },
                |pc| {
                    let static_pc = pc.wrapping_sub(bias);
                    db.function_index_at(static_pc).map(|idx| {
                        let name = &db.functions[idx].name;
                        renames.get(name).cloned().unwrap_or_else(|| name.clone())
                    })
                },
            )
        } else {
            Vec::new()
        };
        self.dbg_frames = frames;
        if let Some(regs) = &self.dbg_regs {
            for name in Registers::NAMES {
                if let Some(v) = regs.get(name) {
                    self.reg_edits
                        .entry(name.to_string())
                        .or_insert_with(|| format!("{v:#X}"));
                }
            }
            self.dbg_status = format!("stopped rip=0x{:X}", regs.rip);
        }
    }

    /// IDA-style stop sync: move every view's cursor to the stopped RIP.
    /// The disassembly selection lands on the RIP instruction, the current
    /// function switches (and re-decompiles) when RIP is in another
    /// function, the pseudocode cursor follows to the RIP line, and the
    /// listing/hex views scroll once to the new cursor. The Hex view is
    /// not switched away from on stop: `hex_scroll_once` makes `hex_view`
    /// scroll to the RIP row and highlight the RIP bytes in place.
    fn propagate_debug_stop(&mut self) {
        let (Some(regs), Some(d)) = (self.dbg_regs, self.debugger.as_ref()) else {
            return;
        };
        let bias = d.load_bias;
        let static_rip = regs.rip.wrapping_sub(bias);
        self.selected_disasm = Some(static_rip);
        self.scroll_listing = true;
        self.hex_scroll_once = true;
        if let Some(idx) = self.db.function_index_at(static_rip) {
            if idx != self.current {
                self.current = idx;
                let func = self.db.functions[idx].clone();
                let backend = crate::decompilers::by_id(&self.backend);
                let _opts = crate::decompilers::options::scoped(self.settings.decompiler_options);
                let mut lines = backend.decompile(&self.db, &func);
                let ctx = PluginContext::from_db(&self.db);
                let _ = self.host.run_hooks(&ctx, &func.name, &mut lines);
                self.display_lines = lines;
            }
            self.selected_pseudo = self
                .display_lines
                .iter()
                .rposition(|l| l.addr.is_some_and(|a| a <= static_rip));
            self.scroll_pseudo = true;
        }
    }

    fn handle_debug_event(&mut self, ev: DebugEvent) {
        match ev {
            DebugEvent::Stopped { reason } => {
                self.log(&format!("[debug] {reason}"));
                self.refresh_debugger_state();
                self.propagate_debug_stop();
                self.reg_edits.clear();
                self.refresh_debugger_state();
            }
            DebugEvent::Exited(code) => {
                self.log(&format!("[debug] exited {code}"));
                self.dbg_status = format!("exited {code}");
                self.dbg_regs = None;
                self.dbg_threads.clear();
                self.dbg_stack.clear();
                self.dbg_frames.clear();
                self.status = format!("debuggee exited {code}");
            }
        }
    }

    fn launch_debugger(&mut self) {
        let Some(path) = self.db.path.clone() else {
            self.log("[debug] open a real ELF file first (the demo database has no process)");
            self.status = "no file to debug".to_string();
            return;
        };
        self.detach_debugger(false);
        let expected_base = self.db.segments.iter().map(|s| s.addr).min().unwrap_or(0);
        match Debugger::launch(&path, &[], expected_base) {
            Ok(mut d) => {
                self.log(&format!(
                    "[debug] launched pid {} bias 0x{:X}",
                    d.pid(),
                    d.load_bias
                ));
                self.apply_breakpoints_to(&mut d);
                self.debugger = Some(d);
                self.dbg_status = "launched (exec stop)".to_string();
                self.sync_dbg_arch_from_db();
                self.refresh_debugger_state();
                self.propagate_debug_stop();
                self.status = "debugger launched".to_string();
            }
            Err(e) => {
                self.log(&format!("[debug] launch failed: {e}"));
                self.status = format!("launch failed: {e}");
            }
        }
    }

    fn connect_gdb(&mut self, addr: String, arch: String) {
        self.detach_debugger(false);
        match Debugger::connect_gdb(&addr, &arch) {
            Ok(mut d) => {
                self.log(&format!("[debug] connected gdbstub {addr} ({arch})"));
                self.apply_breakpoints_to(&mut d);
                self.debugger = Some(d);
                self.dbg_status = format!("connected {addr}");
                self.set_dbg_arch(normalize_dbg_arch(&arch));
                self.refresh_debugger_state();
                self.propagate_debug_stop();
                self.status = "gdbstub connected".to_string();
            }
            Err(e) => {
                self.log(&format!("[debug] gdb connect failed: {e}"));
                self.status = format!("gdb connect failed: {e}");
            }
        }
    }

    fn attach_debugger(&mut self, pid: i32) {
        self.detach_debugger(false);
        let expected_base = self.db.segments.iter().map(|s| s.addr).min().unwrap_or(0);
        match Debugger::attach(pid, expected_base) {
            Ok(mut d) => {
                self.log(&format!(
                    "[debug] attached pid {} bias 0x{:X}",
                    d.pid(),
                    d.load_bias
                ));
                self.apply_breakpoints_to(&mut d);
                self.debugger = Some(d);
                self.dbg_status = format!("attached pid {pid}");
                self.refresh_debugger_state();
                self.propagate_debug_stop();
                self.status = "debugger attached".to_string();
            }
            Err(e) => {
                self.log(&format!("[debug] attach pid {pid} failed: {e}"));
                self.status = format!("attach failed: {e}");
            }
        }
    }

    fn set_watchpoint_from_ui(&mut self) {
        let Some(addr) = parse_hex(&self.watch_addr) else {
            self.log(&format!(
                "[debug] bad watchpoint address: {}",
                self.watch_addr
            ));
            self.status = format!("bad watchpoint address: {}", self.watch_addr);
            return;
        };
        let kind = self.watch_kind;
        let len = if kind == WatchKind::Exec {
            1
        } else {
            self.watch_len
        };
        let result = self
            .debugger
            .as_mut()
            .map(|d| d.set_watchpoint(d.runtime_addr(addr), kind, len));
        let Some(result) = result else {
            self.log("[debug] no debugger running for watchpoint");
            self.status = "no debugger for watchpoint".to_string();
            return;
        };
        match result {
            Ok(slot) => {
                self.log(&format!(
                    "[debug] watchpoint slot {slot} at 0x{addr:X} kind {} len {len}",
                    watch_kind_label(kind)
                ));
                self.status = format!("watchpoint set at 0x{addr:X}");
            }
            Err(e) => {
                self.log(&format!("[debug] set watchpoint 0x{addr:X} failed: {e}"));
                self.status = format!("watchpoint failed: {e}");
            }
        }
    }

    fn remove_watchpoint_slot(&mut self, slot: usize) {
        let result = self.debugger.as_mut().map(|d| d.remove_watchpoint(slot));
        match result {
            Some(Ok(())) => {
                self.log(&format!("[debug] watchpoint slot {slot} cleared"));
                self.status = format!("watchpoint slot {slot} cleared");
            }
            Some(Err(e)) => {
                self.log(&format!(
                    "[debug] remove watchpoint slot {slot} failed: {e}"
                ));
                self.status = format!("remove watchpoint failed: {e}");
            }
            None => {
                self.status = "no debugger for watchpoint".to_string();
            }
        }
    }

    fn apply_breakpoints_to(&mut self, d: &mut Debugger) {
        for bp in self.breakpoints.clone() {
            let rt = d.runtime_addr(bp);
            let cond = self
                .bp_conditions
                .get(&bp)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Err(e) = d.set_breakpoint_with_condition(rt, cond.as_deref()) {
                self.log(&format!("[debug] breakpoint 0x{bp:X} failed: {e}"));
                self.status = format!("breakpoint failed: {e}");
            }
        }
    }

    fn set_breakpoint_condition_from_ui(&mut self, static_addr: u64, text: &str) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            self.bp_conditions.remove(&static_addr);
        } else if let Err(e) = crate::debugger::BreakpointCondition::parse(trimmed) {
            self.log(&format!(
                "[debug] bad breakpoint condition at 0x{static_addr:X}: {e}"
            ));
            self.status = format!("bad breakpoint condition: {e}");
            return;
        } else {
            self.bp_conditions.insert(static_addr, trimmed.to_string());
        }
        let cond = self.bp_conditions.get(&static_addr).cloned();
        let result = match self.debugger.as_mut() {
            Some(d) if d.breakpoints().contains(&d.runtime_addr(static_addr)) => {
                let rt = d.runtime_addr(static_addr);
                Some(d.set_breakpoint_with_condition(rt, cond.as_deref()))
            }
            _ => None,
        };
        match result {
            Some(Ok(())) => {
                self.log(&format!(
                    "[debug] breakpoint 0x{static_addr:X} condition {}",
                    cond.as_deref().unwrap_or("(none)")
                ));
                self.status = format!("breakpoint condition updated at 0x{static_addr:X}");
            }
            Some(Err(e)) => {
                self.log(&format!(
                    "[debug] breakpoint condition at 0x{static_addr:X} failed: {e}"
                ));
                self.status = format!("condition failed: {e}");
            }
            None => {
                self.log(&format!(
                    "[debug] breakpoint 0x{static_addr:X} condition {}",
                    cond.as_deref().unwrap_or("(none)")
                ));
            }
        }
    }

    fn write_memory_from_ui(&mut self, addr_text: &str, data_text: &str) -> Result<(), String> {
        let addr = match parse_hex(addr_text) {
            Some(addr) => addr,
            None => {
                let msg = format!("bad memory address: {}", addr_text.trim());
                self.log(&format!("[debug] {msg}"));
                self.status = msg.clone();
                return Err(msg);
            }
        };
        let bytes = match parse_hex_bytes(data_text) {
            Ok(bytes) => bytes,
            Err(e) => {
                let msg = format!("bad memory bytes: {e}");
                self.log(&format!("[debug] {msg}"));
                self.status = msg.clone();
                return Err(msg);
            }
        };
        let result = match self.debugger.as_mut() {
            Some(d) => {
                let rt = d.runtime_addr(addr);
                d.write_memory(rt, &bytes)
            }
            None => Err("no debugger running".to_string()),
        };
        match result {
            Ok(()) => {
                self.log(&format!(
                    "[debug] wrote {} byte(s) at 0x{addr:X}",
                    bytes.len()
                ));
                self.status = format!("wrote {} byte(s) at 0x{addr:X}", bytes.len());
                Ok(())
            }
            Err(e) => {
                self.log(&format!("[debug] write memory at 0x{addr:X} failed: {e}"));
                self.status = format!("write memory failed: {e}");
                Err(e)
            }
        }
    }

    fn toggle_breakpoint_at(&mut self, static_addr: u64) {
        if self.breakpoints.contains(&static_addr) {
            self.breakpoints.remove(&static_addr);
            self.bp_conditions.remove(&static_addr);
        } else {
            self.breakpoints.insert(static_addr);
        }
        if let Some(d) = self.debugger.as_mut() {
            let rt = d.runtime_addr(static_addr);
            let _ = d.toggle_breakpoint(rt);
        }
        self.log(&format!(
            "[debug] breakpoint {} 0x{static_addr:X}",
            if self.breakpoints.contains(&static_addr) {
                "set at"
            } else {
                "cleared at"
            }
        ));
    }

    fn toggle_bookmark_at(&mut self, static_addr: u64) {
        if self.bookmarks.contains(&static_addr) {
            self.bookmarks.remove(&static_addr);
        } else {
            self.bookmarks.insert(static_addr);
        }
        self.log(&format!(
            "[bookmark] bookmark {} 0x{static_addr:X}",
            if self.bookmarks.contains(&static_addr) {
                "set at"
            } else {
                "cleared at"
            }
        ));
        self.save_settings();
    }

    fn toggle_bookmark_at_cursor(&mut self) {
        let Some(addr) = self
            .selected_disasm
            .or_else(|| self.db.functions.get(self.current).map(|f| f.addr))
        else {
            return;
        };
        self.toggle_bookmark_at(addr);
    }
}

impl DecompApp {
    /// One frame: theme (HexCraft code path), keyboard, menus, toolbar,
    /// docks, central view, dialogs.
    pub fn draw_window(
        &mut self,
        ui: &mut egui::Ui,
        mut read_system_theme: impl FnMut() -> Option<egui::Theme>,
    ) {
        let followed = self.theme == egui::ThemePreference::System;
        if followed && ui.input(|i| i.events.contains(&egui::Event::WindowFocused(true))) {
            self.system_theme = read_system_theme();
        }
        self.draw(ui);
        if !followed && self.theme == egui::ThemePreference::System {
            self.system_theme = read_system_theme();
            ui.ctx().request_repaint();
        }
    }

    /// Capture the current window size and persist it without waiting
    /// for exit. The first change saves at once; rapid resize frames are
    /// debounced to at most one write per second, with a trailing save
    /// once the size has settled.
    fn sync_window_size(&mut self, ctx: &egui::Context) {
        const DEBOUNCE_SECS: f64 = 1.0;
        let rect = ctx.input(|i| i.viewport().inner_rect.unwrap_or_else(|| i.viewport_rect()));
        let w = rect.width().max(0.0) as u32;
        let h = rect.height().max(0.0) as u32;
        if w == 0 || h == 0 {
            return;
        }
        let now = ctx.input(|i| i.time);
        if w != self.settings.window_w || h != self.settings.window_h {
            self.settings.window_w = w;
            self.settings.window_h = h;
            self.window_size_save_pending = true;
        }
        if !self.window_size_save_pending {
            return;
        }
        let due = self
            .window_size_saved_at
            .is_none_or(|saved| now - saved >= DEBOUNCE_SECS);
        if due {
            self.window_size_saved_at = Some(now);
            self.save_settings();
            return;
        }
        if let Some(saved) = self.window_size_saved_at {
            let wait = (saved + DEBOUNCE_SECS - now).max(0.0);
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(wait));
        }
    }

    fn draw(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.sync_window_size(&ctx);
        let dark = apply_theme(ui, self.theme, self.system_theme);
        let pal = Palette {
            dark,
            syntax: self.syntax,
        };
        self.handle_keyboard(&ctx);
        self.top_bar(ui, pal);
        // Dropped files open like HexCraft does.
        let dropped: Vec<std::path::PathBuf> = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        for path in dropped {
            self.open_path(path);
        }

        egui::Panel::bottom("status_bar").show(ui, |ui| self.status_bar(ui, pal));
        if self.show_output {
            egui::Panel::bottom("output_window")
                .resizable(true)
                .default_size(150.0)
                .show(ui, |ui| self.output_pane(ui, pal));
        }
        if self.show_types {
            egui::Panel::right("types_panel")
                .resizable(true)
                .default_size(290.0)
                .show(ui, |ui| self.types_pane(ui, pal));
        }
        if self.show_functions {
            egui::Panel::left("functions_panel")
                .resizable(true)
                .default_size(270.0)
                .show(ui, |ui| self.functions_pane(ui, pal));
        }
        self.central(ui, pal);
        self.dialogs(&ctx);
    }

    fn handle_keyboard(&mut self, ctx: &egui::Context) {
        if ctx.memory(|m| m.focused().is_some()) {
            return;
        }
        let input = ctx.input(|i| i.clone());
        if input.key_pressed(egui::Key::F5) {
            self.decompile_current();
            return;
        }
        // `key_pressed` includes repeats; F2 must fire once per press.
        let f2_pressed = input.events.iter().any(|e| {
            matches!(
                e,
                egui::Event::Key {
                    key: egui::Key::F2,
                    pressed: true,
                    repeat: false,
                    modifiers,
                    ..
                } if !modifiers.command && !modifiers.ctrl
            )
        });
        if f2_pressed {
            if let Some(addr) = self.selected_disasm {
                self.toggle_breakpoint_at(addr);
            }
            return;
        }
        // Ctrl+B (Cmd+B on macOS, via `command` like Ctrl+F/G below) with
        // no other modifiers held.
        if (input.modifiers.command || input.modifiers.ctrl)
            && !input.modifiers.alt
            && !input.modifiers.shift
            && input.key_pressed(egui::Key::B)
        {
            self.toggle_bookmark_at_cursor();
            return;
        }
        if input.key_pressed(egui::Key::Tab) {
            let next = match self.view {
                View::Pseudocode => View::Listing,
                View::Listing => View::Ssa,
                View::Ssa => View::Pseudocode,
                View::Hex => View::Pseudocode,
            };
            self.set_view(next);
            return;
        }
        if input.modifiers.command && input.key_pressed(egui::Key::G) {
            self.dialog = Some(Dialog::Jump {
                input: self
                    .selected_disasm
                    .map(|a| format!("{a:X}"))
                    .unwrap_or_default(),
            });
            self.focus_dialog_once = true;
            return;
        }
        if input.modifiers.command && input.modifiers.shift && input.key_pressed(egui::Key::F) {
            self.open_find_bytes_dialog();
            return;
        }
        if input.modifiers.command && !input.modifiers.shift && input.key_pressed(egui::Key::F) {
            self.dialog = Some(Dialog::Find {
                input: self.find_query.clone(),
            });
            self.focus_dialog_once = true;
            return;
        }
        if input.modifiers.command && input.key_pressed(egui::Key::C) {
            if self.selected_ident.is_some() || !self.display_lines.is_empty() {
                let text = self
                    .display_lines
                    .iter()
                    .map(|l| l.plain())
                    .collect::<Vec<_>>()
                    .join("\n");
                ctx.copy_text(text);
                self.status = "pseudocode copied".to_string();
            }
            return;
        }
        if input.modifiers.command && input.key_pressed(egui::Key::P) {
            self.print_current();
            return;
        }
        if input.key_pressed(egui::Key::Escape) {
            self.selected_ident = None;
            return;
        }
        if !input.modifiers.any() && input.key_pressed(egui::Key::N) {
            if let Some(name) = self.selected_ident.clone() {
                self.open_rename(name);
            }
            return;
        }
        if !input.modifiers.any() && input.key_pressed(egui::Key::Y) {
            if let Some(name) = self.selected_ident.clone() {
                self.open_retype(name);
            }
            return;
        }
        if !input.modifiers.command
            && !input.modifiers.ctrl
            && (input.key_pressed(egui::Key::ArrowDown) || input.key_pressed(egui::Key::ArrowUp))
        {
            let down = input.key_pressed(egui::Key::ArrowDown);
            match self.view {
                View::Pseudocode => {
                    if !self.display_lines.is_empty() {
                        let cur = self.selected_pseudo.unwrap_or(0);
                        let nxt = if down {
                            (cur + 1).min(self.display_lines.len() - 1)
                        } else {
                            cur.saturating_sub(1)
                        };
                        self.selected_pseudo = Some(nxt);
                        if let Some(a) = self.display_lines.get(nxt).and_then(|l| l.addr) {
                            self.selected_disasm = Some(a);
                        }
                        self.scroll_pseudo = true;
                        self.drop_stale_selected_ident();
                    }
                }
                View::Listing => {
                    let target = match self.db.functions.get(self.current) {
                        Some(func) if !func.instructions.is_empty() => {
                            let idx = self.selected_disasm.and_then(|cur| {
                                func.instructions.iter().position(|i| i.addr == cur)
                            });
                            let nxt = match (idx, down) {
                                (Some(i), true) => (i + 1).min(func.instructions.len() - 1),
                                (Some(i), false) => i.saturating_sub(1),
                                (None, true) => 0,
                                (None, false) => func.instructions.len() - 1,
                            };
                            Some(func.instructions[nxt].addr)
                        }
                        _ => None,
                    };
                    if let Some(addr) = target {
                        self.scroll_listing = true;
                        self.selected_disasm = Some(addr);
                        self.selected_pseudo = self
                            .display_lines
                            .iter()
                            .rposition(|l| l.addr.is_some_and(|a| a <= addr));
                        self.drop_stale_selected_ident();
                    }
                }
                // SSA has no cursor state of its own: arrows intentionally
                // move nothing there (no selected_pseudo/selected_disasm/
                // selected_ident change), so the hidden F2 target stays
                // where the Pseudocode/Listing cursor left it.
                View::Ssa => {}
                View::Hex => {}
            }
            return;
        }
    }

    fn drop_stale_selected_ident(&mut self) {
        let Some(ident) = &self.selected_ident else {
            return;
        };
        let on_line = self
            .selected_pseudo
            .and_then(|idx| self.display_lines.get(idx))
            .is_some_and(|line| tokenize(&line.text).iter().any(|t| &t.text == ident));
        if !on_line {
            self.selected_ident = None;
        }
    }

    fn open_rename(&mut self, original: String) {
        let Some(func) = self.db.functions.get(self.current).cloned() else {
            return;
        };
        let is_function = self.renames.contains_key(&original)
            || self.db.function_by_name(&original).is_some()
            || self.db.imports.iter().any(|i| i.name == original)
            || func.name == original;
        let current = if is_function {
            self.renames
                .get(&original)
                .cloned()
                .unwrap_or_else(|| original.clone())
        } else {
            self.var_renames
                .get(&(func.addr, original.clone()))
                .cloned()
                .unwrap_or_else(|| original.clone())
        };
        self.dialog = Some(Dialog::Rename {
            func_addr: func.addr,
            original,
            input: current,
            is_function,
        });
        self.focus_dialog_once = true;
    }

    fn open_retype(&mut self, name: String) {
        let Some(func) = self.db.functions.get(self.current).cloned() else {
            return;
        };
        let is_function = self.renames.contains_key(&name)
            || self.db.function_by_name(&name).is_some()
            || self.db.imports.iter().any(|i| i.name == name)
            || func.name == name;
        if is_function {
            self.open_rename(name);
            return;
        }
        let func_addr = func.addr;
        let input = self
            .retypes
            .get(&(func_addr, name.clone()))
            .cloned()
            .unwrap_or_else(|| self.guess_ident_type(&name));
        self.dialog = Some(Dialog::Retype {
            func_addr,
            var: name,
            input,
        });
        self.focus_dialog_once = true;
    }

    fn top_bar(&mut self, ui: &mut egui::Ui, pal: Palette) {
        egui::Panel::top("menu_toolbar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("Open binary...").clicked() {
                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                            self.open_path(path);
                        }
                        ui.close();
                    }
                    if ui.button("Open project (.dcproj)...").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("DecompilationCraft project", &["dcproj"])
                            .pick_file()
                        {
                            self.open_project(path);
                        }
                        ui.close();
                    }
                    if ui.button("Open demo database").clicked() {
                        *self = Self::new();
                        ui.close();
                    }
                    if ui.button("Save project (.dcproj)...").clicked() {
                        self.save_project_dialog();
                        ui.close();
                    }
                    if ui.button("Run IDC script...").clicked() {
                        self.run_idc_dialog();
                        ui.close();
                    }
                    if ui.button("Load Header File...").clicked() {
                        self.load_header_dialog();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Save pseudocode...").clicked() {
                        self.export_current_decompiled_dialog();
                        ui.close();
                    }
                    if ui.button("Export decompiled...").clicked() {
                        self.export_current_decompiled_dialog();
                        ui.close();
                    }
                    if ui.button("Export all decompiled...").clicked() {
                        self.export_all_decompiled_dialog();
                        ui.close();
                    }
                    let bundle_spec = crate::export::backend_export_spec(&self.backend);
                    let bundle_label = match bundle_spec.bundle_header_extension {
                        Some("h") if bundle_spec.extension == "c" => {
                            "Export C header/source bundle..."
                        }
                        Some(_) => "Export header/source bundle...",
                        None => "Export source bundle...",
                    };
                    if ui.button(bundle_label).clicked() {
                        self.export_bundle_dialog();
                        ui.close();
                    }
                    if ui.button("Print current view... (Ctrl+P)").clicked() {
                        self.print_current();
                        ui.close();
                    }
                    if ui.button("Save as PDF...").clicked() {
                        self.save_pdf_dialog();
                        ui.close();
                    }
                    if ui.button("PDF: all functions...").clicked() {
                        self.save_pdf_all_dialog();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Exit").clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.menu_button("Edit", |ui| {
                    if ui
                        .add_enabled(
                            self.selected_ident.is_some(),
                            egui::Button::new("Rename (N)"),
                        )
                        .clicked()
                    {
                        if let Some(n) = self.selected_ident.clone() {
                            self.open_rename(n);
                        }
                        ui.close();
                    }
                    if ui
                        .add_enabled(
                            self.selected_ident.is_some(),
                            egui::Button::new("Retype variable (Y)"),
                        )
                        .clicked()
                    {
                        if let Some(n) = self.selected_ident.clone() {
                            self.open_retype(n);
                        }
                        ui.close();
                    }
                    if ui.button("Copy pseudocode").clicked() {
                        let text = self
                            .display_lines
                            .iter()
                            .map(|l| l.plain())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.ctx().copy_text(text);
                        self.status = "pseudocode copied".to_string();
                        ui.close();
                    }
                    if ui.button("Copy all decompiled").clicked() {
                        let text = self.all_decompiled_text();
                        ui.ctx().copy_text(text);
                        self.status = "all decompiled code copied".to_string();
                        ui.close();
                    }
                    if ui.button("Save pseudocode...").clicked() {
                        self.export_current_decompiled_dialog();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Patch bytes...").clicked() {
                        self.open_patch_dialog();
                        ui.close();
                    }
                });
                ui.menu_button("Jump", |ui| {
                    if ui.button("Jump to address... (Ctrl+G)").clicked() {
                        self.dialog = Some(Dialog::Jump {
                            input: String::new(),
                        });
                        self.focus_dialog_once = true;
                        ui.close();
                    }
                    if ui.button("Next function").clicked() {
                        let n = (self.current + 1) % self.db.functions.len().max(1);
                        self.select_function(n, true);
                        ui.close();
                    }
                    if ui.button("Previous function").clicked() {
                        let n = (self.current + self.db.functions.len().saturating_sub(1))
                            % self.db.functions.len().max(1);
                        self.select_function(n, true);
                        ui.close();
                    }
                });
                ui.menu_button("Search", |ui| {
                    if ui.button("Find in pseudocode... (Ctrl+F)").clicked() {
                        self.dialog = Some(Dialog::Find {
                            input: self.find_query.clone(),
                        });
                        self.focus_dialog_once = true;
                        ui.close();
                    }
                    if ui.button("Find next").clicked() {
                        self.find_next();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Find bytes... (Ctrl+Shift+F)").clicked() {
                        self.open_find_bytes_dialog();
                        ui.close();
                    }
                });
                ui.menu_button("View", |ui| {
                    let prev_syntax = self.syntax;
                    ui.checkbox(&mut self.syntax, "Syntax colouring");
                    if self.syntax != prev_syntax {
                        self.save_settings();
                    }
                    let is_x86 = matches!(
                        self.db.isa.as_str(),
                        "x86_64" | "i386" | "i486" | "i586" | "pentium"
                    );
                    if is_x86 {
                        let prev_att = self.att_syntax;
                        ui.checkbox(&mut self.att_syntax, "AT&T syntax (x86)");
                        if self.att_syntax != prev_att {
                            self.save_settings();
                        }
                    }
                    ui.separator();
                    if ui.button("Pseudocode-A (F5 decompile)").clicked() {
                        self.set_view(View::Pseudocode);
                        self.decompile_current();
                        ui.close();
                    }
                    if ui.button("IDA View-A (listing, Tab)").clicked() {
                        self.set_view(View::Listing);
                        ui.close();
                    }
                    if ui.button("Hex View-1").clicked() {
                        self.set_view(View::Hex);
                        ui.close();
                    }
                    if ui.button("SSA View").clicked() {
                        self.set_view(View::Ssa);
                        ui.close();
                    }
                    if ui.button("Cross-references").clicked() {
                        self.show_xrefs(None);
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Toggle Bookmark (Ctrl+B)").clicked() {
                        self.toggle_bookmark_at_cursor();
                        ui.close();
                    }
                    ui.menu_button("Bookmarks", |ui| {
                        if self.bookmarks.is_empty() {
                            ui.label(egui::RichText::new("No bookmarks").weak());
                        }
                        for addr in self.bookmarks.clone() {
                            if ui.button(format!("0x{addr:X}")).clicked() {
                                self.jump_to_addr(addr);
                                ui.close();
                            }
                        }
                    });
                });
                ui.menu_button("Debugger", |ui| {
                    if ui.button("Launch (open ELF first)").clicked() {
                        self.launch_debugger();
                        ui.close();
                    }
                    if ui.button("Connect QEMU (gdbstub)...").clicked() {
                        self.dialog = Some(Dialog::ConnectGdb {
                            addr: "127.0.0.1:1234".to_string(),
                            arch: self.db.arch.clone(),
                            launch_cmd: String::new(),
                        });
                        self.focus_dialog_once = true;
                        ui.close();
                    }
                    if ui.button("Attach by PID...").clicked() {
                        self.dialog = Some(Dialog::AttachPid {
                            input: String::new(),
                        });
                        self.focus_dialog_once = true;
                        ui.close();
                    }
                    if ui
                        .add_enabled(self.debugger.is_some(), egui::Button::new("Continue"))
                        .clicked()
                    {
                        self.debug_continue();
                        ui.close();
                    }
                    if ui
                        .add_enabled(self.debugger.is_some(), egui::Button::new("Step into"))
                        .clicked()
                    {
                        self.debug_step_into();
                        ui.close();
                    }
                    if ui
                        .add_enabled(self.debugger.is_some(), egui::Button::new("Step over"))
                        .clicked()
                    {
                        self.debug_step_over();
                        ui.close();
                    }
                    if ui
                        .add_enabled(self.debugger.is_some(), egui::Button::new("Step out"))
                        .clicked()
                    {
                        self.debug_step_out();
                        ui.close();
                    }
                    if ui.button("Detach").clicked() {
                        self.detach_debugger(true);
                        ui.close();
                    }
                });
                ui.menu_button("Options", |ui| {
                    ui.label("Decompiler backend:");
                    for backend in crate::decompilers::all() {
                        let id = backend.id();
                        let label = backend.name();
                        if ui.selectable_label(self.backend == id, label).clicked() {
                            self.switch_backend(id);
                            ui.close();
                        }
                    }
                    ui.separator();
                    ui.label("Theme:");
                    for (pref, label) in [
                        (egui::ThemePreference::System, "System"),
                        (egui::ThemePreference::Dark, "Dark"),
                        (egui::ThemePreference::Light, "Light"),
                    ] {
                        if ui.selectable_label(self.theme == pref, label).clicked() {
                            self.set_theme(pref);
                            ui.close();
                        }
                    }
                    ui.separator();
                    let asm_source = if self.settings.assembler_override().is_some() {
                        "override"
                    } else {
                        "auto"
                    };
                    ui.label(format!(
                        "Assembler ({asm_source}): {}",
                        self.db.assembler.as_deref().unwrap_or("unknown")
                    ));
                    if ui.button("Assembler override...").clicked() {
                        self.dialog = Some(Dialog::AssemblerOverride {
                            input: self.db.assembler.clone().unwrap_or_default(),
                        });
                        self.focus_dialog_once = true;
                        ui.close();
                    }
                    if self.settings.assembler_override().is_some()
                        && ui.button("Auto (clear override)").clicked()
                    {
                        self.apply_assembler_override_input("");
                        ui.close();
                    }
                    ui.menu_button("Decompiler options", |ui| {
                        use crate::decompilers::options::{
                            BraceStyle, CommentStyle, IntegerFormat,
                        };
                        let prev = self.settings.decompiler_options;
                        {
                            let d = &mut self.settings.decompiler_options;
                            ui.checkbox(&mut d.jumptable_recovery, "Jump-table (switch) recovery");
                            ui.checkbox(&mut d.simplify_passes, "Simplify passes (const-fold/DCE)");
                            ui.checkbox(&mut d.goto_folds, "Loop/originality folds");
                            ui.checkbox(&mut d.dwarf_macro_names, "DWARF macro constant names");
                            ui.checkbox(
                                &mut d.dwarf_locals_as_params,
                                "DWARF locals as parameter names",
                            );
                            ui.checkbox(
                                &mut d.eliminate_unreachable_code,
                                "Eliminate unreachable code",
                            );
                            ui.checkbox(&mut d.file_line_comments, "File:line comments");
                            ui.label("Integer format:");
                            for (fmt, label) in [
                                (IntegerFormat::BestFit, "Best fit"),
                                (IntegerFormat::Hex, "Hexadecimal"),
                                (IntegerFormat::Decimal, "Decimal"),
                            ] {
                                if ui
                                    .selectable_label(d.integer_format == fmt, label)
                                    .clicked()
                                {
                                    d.integer_format = fmt;
                                }
                            }
                            ui.label("Brace style:");
                            for (style, label) in [
                                (BraceStyle::OwnLine, "Own line"),
                                (BraceStyle::SameLine, "Same line"),
                            ] {
                                if ui.selectable_label(d.brace_style == style, label).clicked() {
                                    d.brace_style = style;
                                }
                            }
                            ui.label("Comment style:");
                            for (style, label) in [
                                (CommentStyle::Cpp, "// C++-style"),
                                (CommentStyle::C, "/* C-style */"),
                            ] {
                                if ui
                                    .selectable_label(d.comment_style == style, label)
                                    .clicked()
                                {
                                    d.comment_style = style;
                                }
                            }
                            ui.label("Indent width (spaces):");
                            ui.add(egui::DragValue::new(&mut d.indent_width).range(1..=16));
                            ui.label("Max instructions per function (0 = unlimited):");
                            ui.add(
                                egui::DragValue::new(&mut d.max_instructions_per_function)
                                    .range(0..=1_000_000usize),
                            );
                            ui.label("Max jump-table entries (0 = no option cap):");
                            ui.add(egui::DragValue::new(&mut d.max_jump_table_entries));
                        }
                        if self.settings.decompiler_options != prev {
                            self.save_settings();
                            self.compute_display_lines();
                        }
                    });
                });
                ui.menu_button("Windows", |ui| {
                    let prev_panes = (self.show_functions, self.show_output, self.show_types);
                    ui.checkbox(&mut self.show_functions, "Functions / Symbol Tree");
                    ui.checkbox(&mut self.show_output, "Output");
                    ui.checkbox(&mut self.show_types, "Data Type Manager + Debugger");
                    if (self.show_functions, self.show_output, self.show_types) != prev_panes {
                        self.save_settings();
                    }
                });
                ui.menu_button("Plugins", |ui| {
                    if ui.button("Plugin list...").clicked() {
                        self.dialog = Some(Dialog::Plugins);
                        ui.close();
                    }
                    if ui.button("Load native plugin (.so)...").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("Native plugin", &["so", "dll", "dylib"])
                            .pick_file()
                        {
                            let is_pe = plugin_is_pe(&path);
                            let via_wine = if is_pe { " via Wine shim" } else { "" };
                            match if is_pe {
                                self.host.load_wine(&path)
                            } else {
                                self.host.load_native(&path)
                            } {
                                Ok(name) => {
                                    self.log(&format!("[Plugin] loaded {name}{via_wine}"));
                                    let ctx = PluginContext::from_db(&self.db);
                                    let msgs = self.host.init_all(&ctx);
                                    self.output.extend(msgs);
                                    self.compute_display_lines();
                                }
                                Err(e) => self.log(&format!("[Plugin] load failed{via_wine}: {e}")),
                            }
                        }
                        ui.close();
                    }
                    if ui.button("Run banner plugin").clicked() {
                        let lines = self.host.run_plugin("banner");
                        self.output.extend(lines);
                        ui.close();
                    }
                });
                ui.menu_button("Help", |ui| {
                    if ui.button("About DecompilationCraft").clicked() {
                        self.dialog = Some(Dialog::About);
                        ui.close();
                    }
                });
            });
            ui.separator();
            // Toolbar row.
            ui.horizontal(|ui| {
                let _ = pal;
                if ui
                    .button("Open")
                    .on_hover_text("Open binary (ELF/PE/Mach-O/COFF/ECOFF/a.out/raw)")
                    .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        self.open_path(path);
                    }
                }
                if ui
                    .button("Decompile")
                    .on_hover_text("Re-run the backend (F5)")
                    .clicked()
                {
                    self.decompile_current();
                }
                if ui
                    .selectable_label(self.view == View::Pseudocode, "Pseudocode")
                    .on_hover_text("Hex-Rays / Ghidra pseudocode window")
                    .clicked()
                {
                    self.set_view(View::Pseudocode);
                }
                if ui
                    .selectable_label(self.view == View::Listing, "Listing")
                    .on_hover_text("Disassembly (IDA View-A / Ghidra Listing)")
                    .clicked()
                {
                    self.set_view(View::Listing);
                }
                if ui
                    .selectable_label(self.view == View::Hex, "Hex")
                    .on_hover_text("Hex view (segment bytes)")
                    .clicked()
                {
                    self.set_view(View::Hex);
                }
                if ui
                    .selectable_label(self.view == View::Ssa, "SSA")
                    .on_hover_text("SSA view (lifted from current function)")
                    .clicked()
                {
                    self.set_view(View::Ssa);
                }
                ui.separator();
                let attached =
                    self.debugger.is_some() && !self.debugger.as_ref().unwrap().is_exited();
                if ui
                    .button("Run")
                    .on_hover_text("Launch/continue under ptrace")
                    .clicked()
                {
                    if self.debugger.is_none() {
                        self.launch_debugger();
                    } else {
                        self.debug_continue();
                    }
                }
                if ui
                    .button("QEMU")
                    .on_hover_text("Connect to QEMU gdbstub (host:port)")
                    .clicked()
                {
                    self.dialog = Some(Dialog::ConnectGdb {
                        addr: "127.0.0.1:1234".to_string(),
                        arch: self.db.arch.clone(),
                        launch_cmd: String::new(),
                    });
                    self.focus_dialog_once = true;
                }
                if ui
                    .add_enabled(attached, egui::Button::new("Step into"))
                    .on_hover_text("Step into (single-step)")
                    .clicked()
                {
                    self.debug_step_into();
                }
                if ui
                    .add_enabled(attached, egui::Button::new("Step over"))
                    .on_hover_text("Step over (call = run to return)")
                    .clicked()
                {
                    self.debug_step_over();
                }
                if ui
                    .add_enabled(attached, egui::Button::new("Step out"))
                    .on_hover_text("Step out (run to caller)")
                    .clicked()
                {
                    self.debug_step_out();
                }
                ui.separator();
                if matches!(
                    self.db.isa.as_str(),
                    "x86_64" | "i386" | "i486" | "i586" | "pentium"
                ) {
                    let syn_label = if self.att_syntax { "AT&T" } else { "Intel" };
                    if ui
                        .selectable_label(self.att_syntax, syn_label)
                        .on_hover_text("Toggle Intel/AT&T x86 syntax")
                        .clicked()
                    {
                        self.att_syntax = !self.att_syntax;
                        self.save_settings();
                    }
                }
                ui.separator();
                let backend_name = crate::decompilers::by_id(&self.backend).name().to_string();
                ui.label(format!("backend: {backend_name}"));
                ui.label(format!("{} functions", self.db.functions.len()));

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.menu_button("Windows ▾", |ui| {
                        let prev_panes = (self.show_functions, self.show_output, self.show_types);
                        ui.checkbox(&mut self.show_functions, "Functions / Symbol Tree");
                        ui.checkbox(&mut self.show_output, "Output");
                        ui.checkbox(&mut self.show_types, "Data Type Manager + Debugger");
                        if (self.show_functions, self.show_output, self.show_types) != prev_panes {
                            self.save_settings();
                        }
                    });
                    let theme_label = match self.theme {
                        egui::ThemePreference::System => {
                            format!(
                                "Theme: System ({})",
                                if pal.dark { "Dark" } else { "Light" }
                            )
                        }
                        egui::ThemePreference::Dark => "Theme: Dark".to_string(),
                        egui::ThemePreference::Light => "Theme: Light".to_string(),
                    };
                    if ui
                        .button(theme_label)
                        .on_hover_text("Cycle theme (System/Dark/Light)")
                        .clicked()
                    {
                        let next = match self.theme {
                            egui::ThemePreference::System => egui::ThemePreference::Dark,
                            egui::ThemePreference::Dark => egui::ThemePreference::Light,
                            egui::ThemePreference::Light => egui::ThemePreference::System,
                        };
                        self.set_theme(next);
                    }
                });
            });
        });
    }

    fn debug_continue(&mut self) {
        if let Some(d) = self.debugger.as_mut() {
            match d.continue_() {
                Ok(ev) => self.handle_debug_event(ev),
                Err(e) => self.log(&format!("[debug] continue failed: {e}")),
            }
        }
    }
    fn debug_step_into(&mut self) {
        if let Some(d) = self.debugger.as_mut() {
            match d.step_into() {
                Ok(ev) => self.handle_debug_event(ev),
                Err(e) => self.log(&format!("[debug] step failed: {e}")),
            }
        }
    }
    fn debug_step_over(&mut self) {
        if let Some(d) = self.debugger.as_mut() {
            match d.step_over() {
                Ok(ev) => self.handle_debug_event(ev),
                Err(e) => self.log(&format!("[debug] step over failed: {e}")),
            }
        }
    }
    fn debug_step_out(&mut self) {
        if let Some(d) = self.debugger.as_mut() {
            match d.step_out() {
                Ok(ev) => self.handle_debug_event(ev),
                Err(e) => self.log(&format!("[debug] step out failed: {e}")),
            }
        }
    }

    fn find_next(&mut self) {
        if self.find_query.is_empty() {
            return;
        }
        let start = self.selected_pseudo.map(|i| i + 1).unwrap_or(0);
        let n = self.display_lines.len();
        for k in 0..n {
            let idx = (start + k) % n.max(1);
            if self.display_lines[idx].text.contains(&self.find_query) {
                self.selected_pseudo = Some(idx);
                if let Some(a) = self.display_lines[idx].addr {
                    self.selected_disasm = Some(a);
                }
                self.scroll_pseudo = true;
                // Highlight the first matching identifier-ish token. Clear
                // first: a match with no such token must not leave the
                // previous line's ident selected (N/Y would act on it).
                self.selected_ident = None;
                for tok in tokenize(&self.display_lines[idx].text) {
                    if tok.text.contains(&self.find_query) && tok.is_ident_like() {
                        self.selected_ident = Some(tok.text.clone());
                        break;
                    }
                }
                self.status = format!("found at line {}", idx + 1);
                return;
            }
        }
        self.status = "not found".to_string();
    }

    fn functions_pane(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let _ = pal;
        ui.label(egui::RichText::new("Functions").strong());
        ui.horizontal(|ui| {
            for (tab, label) in [
                (LeftTab::Functions, "Functions"),
                (LeftTab::Imports, "Imports"),
                (LeftTab::Strings, "Strings"),
                (LeftTab::Xrefs, "Xrefs"),
            ] {
                if ui.selectable_label(self.left_tab == tab, label).clicked() {
                    self.left_tab = tab;
                }
            }
        });
        ui.separator();
        match self.left_tab {
            LeftTab::Functions => {
                ui.add(egui::TextEdit::singleline(&mut self.fn_filter).hint_text("filter"));
                let filter = self.fn_filter.to_lowercase();
                let mut chosen: Option<usize> = None;
                egui::ScrollArea::vertical()
                    .id_salt("funcs")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Address").strong());
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(egui::RichText::new("Size").strong());
                                },
                            );
                        });
                        for (idx, f) in self.db.functions.iter().enumerate() {
                            let name = self.display_name(f);
                            if !filter.is_empty()
                                && !name.to_lowercase().contains(&filter)
                                && !format!("{:X}", f.addr).to_lowercase().contains(&filter)
                            {
                                continue;
                            }
                            let label = format!("0x{:X}  {}", f.addr, name);
                            let resp = ui.selectable_label(idx == self.current, label);
                            if resp.double_clicked() {
                                chosen = Some(idx);
                            } else if resp.clicked() {
                                chosen = Some(idx);
                            }
                            let _ = resp.on_hover_text(format!("{} size {} bytes", name, f.size()));
                        }
                    });
                if let Some(idx) = chosen {
                    self.select_function(idx, true);
                }
            }
            LeftTab::Imports => {
                egui::ScrollArea::vertical()
                    .id_salt("imports")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut clicked: Option<String> = None;
                        for imp in &self.db.imports {
                            let addr = imp.addr.map(|a| format!("0x{a:X}")).unwrap_or_default();
                            if ui
                                .selectable_label(false, format!("{}  {}", addr, imp.name))
                                .clicked()
                            {
                                clicked = Some(imp.name.clone());
                            }
                        }
                        if let Some(name) = clicked {
                            let n = self
                                .db
                                .functions
                                .iter()
                                .flat_map(|f| &f.instructions)
                                .filter(|i| {
                                    i.target.is_some_and(|t| {
                                        self.db.name_for_addr(t).as_deref() == Some(name.as_str())
                                    })
                                })
                                .count();
                            self.log(&format!("[xref] {name}: {n} call sites"));
                            self.status = format!("{name}: {n} xrefs");
                        }
                    });
            }
            LeftTab::Strings => {
                egui::ScrollArea::vertical()
                    .id_salt("strings")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut clicked: Option<u64> = None;
                        for s in &self.db.strings {
                            let text: String = s.text.chars().take(48).collect();
                            if ui
                                .selectable_label(false, format!("0x{:X}  \"{text}\"", s.addr))
                                .clicked()
                            {
                                clicked = Some(s.addr);
                            }
                        }
                        if let Some(addr) = clicked {
                            self.log(&format!("[string] 0x{addr:X}"));
                            if let Some(idx) = self.db.functions.iter().position(|f| {
                                f.instructions.iter().any(|i| i.rip_target == Some(addr))
                            }) {
                                self.select_function(idx, true);
                            }
                        }
                    });
            }
            LeftTab::Xrefs => self.xrefs_pane(ui, pal),
        }
    }

    fn xrefs_pane(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let _ = pal;
        let Some(addr) = self.xref_target_addr() else {
            ui.label(egui::RichText::new("No address selected").weak());
            return;
        };
        let target = self
            .db
            .name_for_addr(addr)
            .unwrap_or_else(|| Database::sub_name(addr));
        ui.label(egui::RichText::new(format!("Cross-references 0x{addr:X} {target}")).strong());
        let to = xrefs_to(&self.db, addr);
        let from = xrefs_from_target(&self.db, addr);
        let mut jump: Option<u64> = None;
        egui::ScrollArea::vertical()
            .id_salt("xrefs")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(format!("Xrefs to 0x{addr:X} ({})", to.len())).strong(),
                );
                if to.is_empty() {
                    ui.label(egui::RichText::new("none").weak());
                }
                for entry in &to {
                    let label = xref_row_label(&self.db, entry);
                    if ui
                        .selectable_label(false, label)
                        .on_hover_text(format!("go to 0x{:X}", entry.frm))
                        .clicked()
                    {
                        jump = Some(entry.frm);
                    }
                }
                ui.separator();
                ui.label(
                    egui::RichText::new(format!("Xrefs from 0x{addr:X} ({})", from.len())).strong(),
                );
                if from.is_empty() {
                    ui.label(egui::RichText::new("none").weak());
                }
                for entry in &from {
                    let label = xref_row_label(&self.db, entry);
                    if ui
                        .selectable_label(false, label)
                        .on_hover_text(format!("go to 0x{:X}", entry.to))
                        .clicked()
                    {
                        jump = Some(entry.to);
                    }
                }
            });
        if let Some(target) = jump {
            self.navigate_to_addr(target);
        }
    }

    fn types_pane(&mut self, ui: &mut egui::Ui, pal: Palette) {
        egui::ScrollArea::vertical()
            .id_salt("types")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(egui::RichText::new("Local Types").strong());
                for t in &self.db.local_types {
                    ui.label(format!("{} ({} bytes)", t.name, t.size));
                    for (ty, name, off) in &t.fields {
                        ui.label(
                            egui::RichText::new(format!("  +{off:02X}  {ty} {name}"))
                                .color(ui.visuals().weak_text_color()),
                        );
                    }
                }
                if self.db.local_types.is_empty() {
                    ui.label(egui::RichText::new("no local types").weak());
                }
                ui.separator();
                ui.label(egui::RichText::new("Debug locals").strong());
                let func = self.db.functions.get(self.current);
                match func {
                    Some(f) if !f.debug_locals.is_empty() => {
                        for local in &f.debug_locals {
                            ui.label(local);
                        }
                    }
                    _ => {
                        ui.label(egui::RichText::new("none (no DWARF/PDB locals)").weak());
                    }
                }
                if let Some(f) = func {
                    if let Some((name, module)) = &f.library {
                        ui.label(format!("LibMatch: {name} ({module})"));
                    }
                }
                ui.separator();
                ui.label(egui::RichText::new("Selection").strong());
                match &self.selected_ident {
                    Some(ident) => {
                        ui.label(format!("name: {ident}"));
                        let ty = self.guess_ident_type(ident);
                        ui.label(format!("type: {ty}"));
                        let count = self
                            .display_lines
                            .iter()
                            .map(|l| {
                                tokenize(&l.text)
                                    .iter()
                                    .filter(|t| t.text == *ident)
                                    .count()
                            })
                            .sum::<usize>();
                        ui.label(format!("occurrences here: {count}"));
                        if ui.button("Rename (N)").clicked() {
                            let n = ident.clone();
                            self.open_rename(n);
                        }
                    }
                    None => {
                        ui.label(
                            egui::RichText::new("click an identifier in the pseudocode").weak(),
                        );
                    }
                }
                // Debugger panes (same dock, Ghidra-style).
                ui.separator();
                egui::CollapsingHeader::new("Debugger")
                    .default_open(true)
                    .show(ui, |ui| {
                        ui.label(format!("state: {}", self.dbg_status));
                        ui.horizontal(|ui| {
                            if ui.button("Run/Continue").clicked() {
                                if self.debugger.is_none() {
                                    self.launch_debugger();
                                } else {
                                    self.debug_continue();
                                }
                            }
                            if ui
                                .add_enabled(
                                    self.debugger.is_some(),
                                    egui::Button::new("Step into"),
                                )
                                .clicked()
                            {
                                self.debug_step_into();
                            }
                            if ui
                                .add_enabled(
                                    self.debugger.is_some(),
                                    egui::Button::new("Step over"),
                                )
                                .clicked()
                            {
                                self.debug_step_over();
                            }
                            if ui
                                .add_enabled(self.debugger.is_some(), egui::Button::new("Step out"))
                                .clicked()
                            {
                                self.debug_step_out();
                            }
                        });
                        ui.label("Threads");
                        let current_tid = self.debugger.as_ref().map(|d| d.current_tid());
                        let mut select_tid: Option<i32> = None;
                        if self.dbg_threads.is_empty() {
                            ui.label(egui::RichText::new("none").weak());
                        }
                        for tid in self.dbg_threads.clone() {
                            let label = format!(
                                "{} {tid}",
                                if Some(tid) == current_tid { "*" } else { " " }
                            );
                            if ui
                                .selectable_label(Some(tid) == current_tid, label)
                                .clicked()
                            {
                                select_tid = Some(tid);
                            }
                        }
                        if let Some(tid) = select_tid {
                            if self.debugger.as_mut().is_some_and(|d| d.select_thread(tid)) {
                                self.reg_edits.clear();
                                self.refresh_debugger_state();
                            }
                        }
                        ui.label("Registers");
                        if let Some(regs) = self.dbg_regs.clone() {
                            // `Registers` is x86_64-shaped even for an AArch64
                            // GDB guest (`gdb_regs_to_x86` maps x0.. onto
                            // rax..); rows are (display label, field name) so
                            // the pane shows ARM names while `reg_edits` and
                            // `Registers::get` keep using field names. x6, x7,
                            // x16-x28 and x30 have no field in that mapping
                            // and are not shown (no fake values).
                            let rows: Vec<(&str, &str)> = if self.dbg_arch == "aarch64" {
                                vec![
                                    ("x0", "rax"),
                                    ("x1", "rbx"),
                                    ("x2", "rcx"),
                                    ("x3", "rdx"),
                                    ("x4", "rsi"),
                                    ("x5", "rdi"),
                                    ("x8", "r8"),
                                    ("x9", "r9"),
                                    ("x10", "r10"),
                                    ("x11", "r11"),
                                    ("x12", "r12"),
                                    ("x13", "r13"),
                                    ("x14", "r14"),
                                    ("x15", "r15"),
                                    ("x29", "rbp"),
                                    ("sp", "rsp"),
                                    ("pc", "rip"),
                                    ("cpsr", "eflags"),
                                ]
                            } else {
                                Registers::NAMES.iter().map(|n| (*n, *n)).collect()
                            };
                            for (label, field) in rows {
                                let val = regs.get(field).unwrap_or(0);
                                ui.horizontal(|ui| {
                                    ui.label(format!("{label:<7}"));
                                    let mut text = self
                                        .reg_edits
                                        .entry(field.to_string())
                                        .or_insert_with(|| format!("{val:#X}"))
                                        .clone();
                                    let resp = ui.add(
                                        egui::TextEdit::singleline(&mut text).desired_width(130.0),
                                    );
                                    self.reg_edits.insert(field.to_string(), text.clone());
                                    if resp.lost_focus() {
                                        if let Some(v) = parse_hex(&text) {
                                            if let Some(d) = self.debugger.as_mut() {
                                                // Native backends take the field
                                                // name; the GDB AArch64 backend
                                                // takes the ARM name (`x0`, `sp`,
                                                // `pc`, `cpsr`), so retry with the
                                                // label when the field is rejected.
                                                if d.set_register(field, v).is_err()
                                                    && self.dbg_arch == "aarch64"
                                                {
                                                    let _ = d.set_register(label, v);
                                                }
                                                self.log(&format!("[debug] {label} = 0x{v:X}"));
                                            }
                                        }
                                        self.reg_edits.insert(field.to_string(), text);
                                    }
                                });
                            }
                            if self.dbg_arch == "aarch64" {
                                ui.label(
                                    egui::RichText::new(
                                        "x6, x7, x16-x28, x30 not in backend register mapping",
                                    )
                                    .weak(),
                                );
                            } else if self.dbg_arch == "arm32" {
                                ui.label(egui::RichText::new("(arm32 regs unsupported)").weak());
                            }
                        } else {
                            ui.label(egui::RichText::new("not launched").weak());
                        }
                        ui.label(if self.dbg_arch == "aarch64" {
                            "Stack (SP)"
                        } else {
                            "Stack (RSP)"
                        });
                        let mut jump_target: Option<u64> = None;
                        for (addr, val) in &self.dbg_stack {
                            let resp = ui.label(
                                egui::RichText::new(format!("0x{addr:X}: 0x{val:016X}"))
                                    .monospace(),
                            );
                            if resp.clicked() {
                                jump_target = Some(*val);
                            }
                        }
                        if let Some(target) = jump_target {
                            self.jump_to_addr(target);
                        }
                        let frame_bias = self.debugger.as_ref().map(|d| d.load_bias).unwrap_or(0);
                        ui.label("Call stack");
                        if self.dbg_frames.is_empty() {
                            ui.label(egui::RichText::new("none").weak());
                        } else {
                            let mut frame_jump: Option<u64> = None;
                            for (index, (addr, name)) in self.dbg_frames.clone().iter().enumerate()
                            {
                                let static_addr = addr.wrapping_sub(frame_bias);
                                let label = format!(
                                    "#{index} 0x{static_addr:X} {}",
                                    name.as_deref().unwrap_or("-")
                                );
                                let resp = ui
                                    .selectable_label(false, egui::RichText::new(label).monospace())
                                    .on_hover_text("Jump to frame address");
                                if resp.clicked() {
                                    frame_jump = Some(static_addr);
                                }
                            }
                            if let Some(addr) = frame_jump {
                                self.jump_to_addr(addr);
                            }
                        }
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(
                                    self.debugger.is_some(),
                                    egui::Button::new("Edit memory..."),
                                )
                                .on_hover_text(
                                    "Write bytes to debuggee memory (gdbstub backend; static address)",
                                )
                                .clicked()
                            {
                                self.dialog = Some(Dialog::EditMemory {
                                    addr: self
                                        .selected_disasm
                                        .map(|a| format!("0x{a:X}"))
                                        .unwrap_or_default(),
                                    data: String::new(),
                                    error: String::new(),
                                });
                                self.focus_dialog_once = true;
                            }
                        });
                        ui.label(format!("Breakpoints ({})", self.breakpoints.len()));
                        if self.breakpoints.is_empty() {
                            ui.label(egui::RichText::new("no breakpoints (F2 toggles)").weak());
                        }
                        let mut remove: Option<u64> = None;
                        let mut jump: Option<u64> = None;
                        let mut cond_update: Option<(u64, String)> = None;
                        for bp in &self.breakpoints.clone() {
                            let func_name = self
                                .db
                                .function_index_at(*bp)
                                .map(|idx| self.display_name(&self.db.functions[idx]))
                                .unwrap_or_else(|| "-".to_string());
                            ui.horizontal(|ui| {
                                let resp = ui.selectable_label(
                                    false,
                                    egui::RichText::new(format!("0x{bp:X}  {func_name}"))
                                        .monospace(),
                                );
                                if resp.clicked() {
                                    jump = Some(*bp);
                                }
                                if ui.button("x").on_hover_text("Remove breakpoint").clicked() {
                                    remove = Some(*bp);
                                }
                            });
                            let old_cond =
                                self.bp_conditions.get(bp).cloned().unwrap_or_default();
                            let mut cond_text = old_cond.clone();
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("cond").weak());
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut cond_text)
                                        .desired_width(150.0)
                                        .hint_text("reg==value / reg!=value"),
                                );
                                if resp.lost_focus() && cond_text != old_cond {
                                    cond_update = Some((*bp, cond_text.clone()));
                                }
                            });
                        }
                        if let Some(addr) = remove {
                            self.toggle_breakpoint_at(addr);
                        } else if let Some(addr) = jump {
                            self.jump_to_addr(addr);
                        }
                        if let Some((addr, text)) = cond_update {
                            if remove != Some(addr) {
                                self.set_breakpoint_condition_from_ui(addr, &text);
                            }
                        }
                        ui.separator();
                        let active_watchpoints = self
                            .debugger
                            .as_ref()
                            .map(|d| d.watchpoints())
                            .unwrap_or_default();
                        ui.label(format!("Watchpoints ({})", active_watchpoints.len()));
                        if self.watch_addr.trim().is_empty() {
                            if let Some(addr) = self.selected_disasm {
                                self.watch_addr = format!("0x{addr:X}");
                            }
                        }
                        if self.watch_kind == WatchKind::Exec {
                            self.watch_len = 1;
                        }
                        let mut set_watch = false;
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.watch_addr)
                                    .desired_width(110.0)
                                    .hint_text("address"),
                            );
                            egui::ComboBox::from_id_salt("watch_kind")
                                .selected_text(watch_kind_label(self.watch_kind))
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.watch_kind,
                                        WatchKind::Write,
                                        "Write",
                                    );
                                    ui.selectable_value(
                                        &mut self.watch_kind,
                                        WatchKind::Read,
                                        "Read",
                                    );
                                    ui.selectable_value(
                                        &mut self.watch_kind,
                                        WatchKind::Access,
                                        "Access",
                                    );
                                    ui.selectable_value(
                                        &mut self.watch_kind,
                                        WatchKind::Exec,
                                        "Exec",
                                    );
                                });
                            ui.add_enabled_ui(self.watch_kind != WatchKind::Exec, |ui| {
                                egui::ComboBox::from_id_salt("watch_len")
                                    .selected_text(format!("{} B", self.watch_len))
                                    .show_ui(ui, |ui| {
                                        for len in [1_u64, 2, 4, 8] {
                                            ui.selectable_value(
                                                &mut self.watch_len,
                                                len,
                                                format!("{len} B"),
                                            );
                                        }
                                    });
                            });
                            if ui
                                .add_enabled(self.debugger.is_some(), egui::Button::new("Set"))
                                .clicked()
                            {
                                set_watch = true;
                            }
                        });
                        let mut remove_watch: Option<usize> = None;
                        let bias = self.debugger.as_ref().map(|d| d.load_bias).unwrap_or(0);
                        for wp in &active_watchpoints {
                            let static_addr = wp.addr.wrapping_sub(bias);
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "slot {} 0x{static_addr:X} {} {}B",
                                        wp.slot,
                                        watch_kind_label(wp.kind),
                                        wp.len,
                                    ))
                                    .monospace(),
                                );
                                if ui.button("x").on_hover_text("Remove watchpoint").clicked() {
                                    remove_watch = Some(wp.slot);
                                }
                            });
                        }
                        if set_watch {
                            self.set_watchpoint_from_ui();
                        }
                        if let Some(slot) = remove_watch {
                            self.remove_watchpoint_slot(slot);
                        }
                        let _ = pal;
                    });
            });
    }

    fn guess_ident_type(&self, ident: &str) -> String {
        // Find a declaration line for this identifier in the current pseudo.
        for line in &self.display_lines {
            let toks = tokenize(&line.text);
            if let Some(pos) = toks.iter().position(|t| t.text == ident) {
                let mut ty: Vec<&str> = toks[..pos]
                    .iter()
                    .filter(|t| t.kind == TokKind::Type)
                    .map(|t| t.text.as_str())
                    .collect();
                if !ty.is_empty() {
                    if let Some(custom) = self
                        .db
                        .functions
                        .get(self.current)
                        .and_then(|f| self.retypes.get(&(f.addr, ident.to_string())))
                    {
                        return custom.clone();
                    }
                    return ty.join(" ");
                }
                let _ = &mut ty;
            }
        }
        if self.db.function_by_name(ident).is_some()
            || self.db.imports.iter().any(|i| i.name == ident)
        {
            return "function".to_string();
        }
        "unknown".to_string()
    }

    fn output_pane(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let _ = pal;
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Output").strong());
            if ui.button("Clear").clicked() {
                self.output.clear();
            }
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(self.output.join("\n"));
            }
        });
        egui::ScrollArea::vertical()
            .id_salt("output")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in &self.output {
                    ui.label(egui::RichText::new(line).monospace().size(12.0));
                }
            });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let _ = pal;
        ui.horizontal(|ui| {
            let func = self.db.functions.get(self.current);
            ui.label(format!("{} | {}", self.db.format, self.db.arch));
            ui.label(format!(
                "| Compiler: {} | Assembler: {} | ABI: {}",
                self.db.compiler.as_deref().unwrap_or("unknown"),
                self.db.assembler.as_deref().unwrap_or("unknown"),
                self.db.calling_convention.as_deref().unwrap_or("unknown")
            ));
            if let Some(f) = func {
                ui.label(format!("| {} 0x{:X}", self.display_name(f), f.addr));
            }
            if let Some(addr) = self.selected_disasm {
                ui.label(format!("| addr 0x{addr:X}"));
            }
            if let Some(ident) = &self.selected_ident {
                ui.label(format!("| {ident}"));
            }
            ui.label(format!("| backend {}", self.backend));
            if !self.bookmarks.is_empty() {
                ui.label(format!("| bookmarks {}", self.bookmarks.len()));
            }
            if self.modified {
                ui.label("| modified");
            }
            ui.label(format!("| debug: {}", self.dbg_status));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(&self.status);
            });
        });
    }

    fn central(&mut self, ui: &mut egui::Ui, pal: Palette) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(pal.pseudocode_bg()))
            .show(ui, |ui| {
                // View tabs, IDA style.
                ui.horizontal(|ui| {
                    let tabs = [
                        (View::Pseudocode, "Pseudocode-A"),
                        (View::Listing, "IDA View-A"),
                        (View::Hex, "Hex View-1"),
                        (View::Ssa, "SSA View"),
                    ];
                    for (view, label) in tabs {
                        if ui.selectable_label(self.view == view, label).clicked() {
                            self.set_view(view);
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(f) = self.db.functions.get(self.current) {
                            ui.label(format!("0x{:X} {}", f.addr, self.display_name(f)));
                        }
                    });
                });
                ui.separator();
                match self.view {
                    View::Pseudocode => self.pseudocode_view(ui, pal),
                    View::Listing => self.listing_view(ui, pal),
                    View::Hex => self.hex_view(ui, pal),
                    View::Ssa => self.ssa_view(ui, pal),
                }
            });
    }

    fn pseudocode_view(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let func_addr = self.db.functions[self.current].addr;
        let lines = std::mem::take(&mut self.display_lines);
        egui::ScrollArea::both()
            .id_salt("pseudocode")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (idx, line) in lines.iter().enumerate() {
                    let rect = egui::Rect::from_min_size(
                        ui.cursor().min,
                        egui::vec2(ui.available_width(), 19.0),
                    );
                    let is_selected_line = self.selected_pseudo == Some(idx);
                    if is_selected_line {
                        ui.painter().rect_filled(
                            rect,
                            egui::CornerRadius::ZERO,
                            pal.selection_bg(),
                        );
                    }
                    if self.scroll_pseudo && is_selected_line {
                        ui.scroll_to_rect(rect, Some(egui::Align::Center));
                    }
                    let mut rename_request: Option<String> = None;
                    let mut clicked_ident: Option<String> = None;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        // Bookmark marker replaces the gutter's trailing
                        // space, so following text stays aligned.
                        let bookmarked = line.addr.is_some_and(|a| self.bookmarks.contains(&a));
                        ui.label(
                            egui::RichText::new(format!(
                                "{idx:>3}{}",
                                if bookmarked { "*" } else { " " }
                            ))
                            .font(egui::FontId::monospace(13.5))
                            .color(if bookmarked {
                                egui::Color32::from_rgb(0xD0, 0xA0, 0x30)
                            } else if pal.dark {
                                egui::Color32::from_gray(110)
                            } else {
                                egui::Color32::from_gray(160)
                            }),
                        );
                        for _ in 0..line.indent {
                            ui.label(
                                egui::RichText::new(
                                    " ".repeat(self.settings.decompiler_options.indent_width),
                                )
                                .font(egui::FontId::monospace(13.5)),
                            );
                        }
                        let toks = tokenize(&line.text);
                        let mut col_chars = (line.indent as usize
                            * self.settings.decompiler_options.indent_width)
                            + 4;
                        // Find the comment for column alignment.
                        let (_code, comment) = crate::pseudocode::code_and_comment(&line.text);
                        let mut first_type = true;
                        let mut seen_ident_pos = false;
                        for tok in &toks {
                            if tok.kind == TokKind::Comment {
                                if let Some(c) = &comment {
                                    let pad = 76usize.saturating_sub(col_chars).clamp(1, 40);
                                    ui.label(
                                        egui::RichText::new(" ".repeat(pad))
                                            .font(egui::FontId::monospace(13.5)),
                                    );
                                    let resp = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(c)
                                                .font(egui::FontId::monospace(13.5))
                                                .color(pal.token_color(TokKind::Comment)),
                                        )
                                        .sense(egui::Sense::click()),
                                    );
                                    let _ = resp;
                                }
                                continue;
                            }
                            // Retype: replace the type run before this ident.
                            if tok.is_ident_like()
                                && !seen_ident_pos
                                && self.retypes.contains_key(&(func_addr, tok.text.clone()))
                            {
                                seen_ident_pos = true;
                            }
                            let mut text = tok.text.clone();
                            if tok.is_ident_like() {
                                text = self.token_display(
                                    func_addr,
                                    &tok.text,
                                    tok.kind == TokKind::Call,
                                );
                            }
                            if tok.kind == TokKind::Type
                                && self.retype_applies_before(&line.text, &toks, tok)
                            {
                                if first_type {
                                    first_type = false;
                                    if let Some(var) = self.retype_target(&line.text, &toks) {
                                        if let Some(custom) =
                                            self.retypes.get(&(func_addr, var.clone()))
                                        {
                                            text = custom.clone();
                                        }
                                    }
                                } else {
                                    text = String::new();
                                }
                            }
                            let is_sel = self.selected_ident.as_deref() == Some(tok.text.as_str())
                                && tok.is_ident_like();
                            let is_find = !self.find_query.is_empty()
                                && tok.text.contains(&self.find_query)
                                && matches!(
                                    tok.kind,
                                    TokKind::Ident | TokKind::Call | TokKind::StringLit
                                );
                            let mut rich = egui::RichText::new(&text)
                                .font(egui::FontId::monospace(13.5))
                                .color(pal.token_color(tok.kind));
                            if is_sel {
                                rich = rich.background_color(pal.selection_bg()).strong();
                            } else if is_find {
                                rich = rich
                                    .background_color(egui::Color32::from_rgb(0xE8, 0xD0, 0x6A));
                            }
                            let sense = if tok.is_ident_like() {
                                egui::Sense::click()
                            } else {
                                egui::Sense::hover()
                            };
                            let resp = ui.add(egui::Label::new(rich).sense(sense));
                            if tok.kind != TokKind::Space {
                                col_chars += text.chars().count();
                            }
                            if resp.clicked() {
                                if tok.is_ident_like() {
                                    clicked_ident = Some(tok.text.clone());
                                }
                            }
                            if resp.double_clicked() && tok.is_ident_like() {
                                rename_request = Some(tok.text.clone());
                            }
                            if tok.kind == TokKind::Call {
                                if let Some(idx2) = self.db.function_by_name(&tok.text) {
                                    let addr = self.db.functions[idx2].addr;
                                    resp.clone().on_hover_text(format!(
                                        "{} @ 0x{:X} (double-click: go)",
                                        tok.text, addr
                                    ));
                                } else if self.db.imports.iter().any(|i| i.name == tok.text) {
                                    resp.clone().on_hover_text(format!("import {}", tok.text));
                                }
                            }
                        }
                    });
                    if let Some(ident) = clicked_ident {
                        self.selected_ident = Some(ident);
                        if line.addr.is_some() {
                            self.selected_disasm = line.addr;
                        }
                    }
                    if rename_request.is_some() {
                        self.selected_pseudo = Some(idx);
                    }
                    // deferred below via stored request on self
                    if let Some(name) = rename_request {
                        self.pending_rename = Some(name);
                    }
                }
            });
        if self.scroll_pseudo {
            self.scroll_pseudo = false;
        }
        if let Some(name) = self.pending_rename.take() {
            self.open_rename(name);
        }
        self.display_lines = lines;
    }

    fn retype_target(&self, line_text: &str, toks: &[crate::pseudocode::Token]) -> Option<String> {
        let func_addr = self.db.functions[self.current].addr;
        for tok in toks {
            if tok.is_ident_like() && self.retypes.contains_key(&(func_addr, tok.text.clone())) {
                return Some(tok.text.clone());
            }
            if tok.text == "(" {
                return None;
            }
        }
        let _ = line_text;
        None
    }

    fn retype_applies_before(
        &self,
        _line_text: &str,
        toks: &[crate::pseudocode::Token],
        tok: &crate::pseudocode::Token,
    ) -> bool {
        // True when this type token sits in a declaration run (before any
        // '(' and before the retyped identifier) on this line.
        let func_addr = self.db.functions[self.current].addr;
        let mut before_paren = true;
        for t in toks {
            if t.text == "(" {
                before_paren = false;
            }
            if std::ptr::eq(t, tok) {
                return before_paren
                    && toks.iter().any(|x| {
                        x.is_ident_like() && self.retypes.contains_key(&(func_addr, x.text.clone()))
                    });
            }
        }
        false
    }

    fn listing_view(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let func = self.db.functions[self.current].clone();
        let bias = self.debugger.as_ref().map(|d| d.load_bias).unwrap_or(0);
        let dbg_rip_static = self.dbg_regs.as_ref().map(|r| r.rip.wrapping_sub(bias));
        // One-shot scroll to the cursor row (debugger stop / jump / arrow
        // navigation): show_rows is virtualized, so set the offset before
        // the range is computed, then center the exact row below.
        let scroll_offset = if self.scroll_listing {
            let row = dbg_rip_static
                .and_then(|rip| func.instructions.iter().position(|i| i.addr == rip))
                .or_else(|| {
                    self.selected_disasm
                        .and_then(|a| func.instructions.iter().position(|i| i.addr == a))
                });
            row.map(|r| (r as f32) * 19.0)
        } else {
            None
        };
        let frame = egui::Frame::new().fill(pal.listing_bg());
        frame.show(ui, |ui| {
            let mut area = egui::ScrollArea::both()
                .id_salt("listing")
                .auto_shrink([false, false]);
            if let Some(y) = scroll_offset {
                area = area.vertical_scroll_offset(y);
            }
            area.show_rows(ui, 19.0, func.instructions.len(), |ui, range| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for row in range {
                    let ins = &func.instructions[row];
                    let rect = egui::Rect::from_min_size(
                        ui.cursor().min,
                        egui::vec2(ui.available_width(), 19.0),
                    );
                    if self.selected_disasm == Some(ins.addr) {
                        ui.painter().rect_filled(
                            rect,
                            egui::CornerRadius::ZERO,
                            pal.selection_bg(),
                        );
                    }
                    if self.scroll_listing && dbg_rip_static == Some(ins.addr) {
                        ui.scroll_to_rect(rect, Some(egui::Align::Center));
                    }
                    let mut clicked_ins: Option<InstructionRef> = None;
                    let mut toggled_bp: Option<u64> = None;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        // Breakpoint gutter.
                        let has_bp = self.breakpoints.contains(&ins.addr);
                        let bp_resp = ui.add(
                            egui::Label::new(
                                egui::RichText::new(if has_bp { "● " } else { "  " })
                                    .font(egui::FontId::monospace(13.5))
                                    .color(egui::Color32::from_rgb(0xD0, 0x30, 0x30)),
                            )
                            .sense(egui::Sense::click()),
                        );
                        if bp_resp.clicked() {
                            toggled_bp = Some(ins.addr);
                        }
                        bp_resp.clone().on_hover_text("toggle breakpoint");
                        // Bookmark gutter (always reserved, so columns align).
                        let bm_resp = ui.add(
                            egui::Label::new(
                                egui::RichText::new(if self.bookmarks.contains(&ins.addr) {
                                    "* "
                                } else {
                                    "  "
                                })
                                .font(egui::FontId::monospace(13.5))
                                .color(egui::Color32::from_rgb(0xD0, 0xA0, 0x30)),
                            )
                            .sense(egui::Sense::hover()),
                        );
                        bm_resp.clone().on_hover_text("bookmark (Ctrl+B)");
                        // Debugger RIP marker.
                        if dbg_rip_static == Some(ins.addr) {
                            ui.label(
                                egui::RichText::new("->")
                                    .font(egui::FontId::monospace(13.5))
                                    .color(egui::Color32::from_rgb(0xD0, 0x30, 0x30)),
                            );
                        } else {
                            ui.label(egui::RichText::new("  ").font(egui::FontId::monospace(13.5)));
                        }
                        ui.label(
                            egui::RichText::new(format!("{:08X} ", ins.addr))
                                .font(egui::FontId::monospace(13.5))
                                .color(if pal.dark {
                                    egui::Color32::from_gray(140)
                                } else {
                                    egui::Color32::from_gray(120)
                                }),
                        );
                        ui.label(
                            egui::RichText::new(format!("{:<47}", ins.bytes_hex()))
                                .font(egui::FontId::monospace(13.5))
                                .color(ui.visuals().weak_text_color()),
                        );
                        let (mnemonic, operands) = if self.att_syntax
                            && matches!(
                                self.db.isa.as_str(),
                                "x86_64" | "i386" | "i486" | "i586" | "pentium"
                            ) {
                            crate::isa::x86_64::to_att_ins(ins)
                        } else {
                            (ins.mnemonic.clone(), ins.operands.clone())
                        };
                        let m_resp = ui.add(
                            egui::Label::new(
                                egui::RichText::new(&mnemonic)
                                    .font(egui::FontId::monospace(13.5))
                                    .strong()
                                    .color(pal.mnemonic_color(&ins.mnemonic)),
                            )
                            .sense(egui::Sense::click()),
                        );
                        if m_resp.clicked() {
                            clicked_ins = Some(InstructionRef {
                                addr: ins.addr,
                                target: ins.target,
                                jump_on_apply: false,
                            });
                        }
                        if !operands.is_empty() {
                            let o_resp = ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!(" {}", operands))
                                        .font(egui::FontId::monospace(13.5))
                                        .color(pal.plain()),
                                )
                                .sense(egui::Sense::click()),
                            );
                            if o_resp.clicked() {
                                clicked_ins = Some(InstructionRef {
                                    addr: ins.addr,
                                    target: ins.target,
                                    jump_on_apply: false,
                                });
                            }
                            if o_resp.double_clicked() {
                                if let Some(t) = ins.target {
                                    clicked_ins = Some(InstructionRef {
                                        addr: ins.addr,
                                        target: Some(t),
                                        jump_on_apply: true,
                                    });
                                }
                            }
                        }
                        if let Some(comment) = &ins.comment {
                            ui.label(
                                egui::RichText::new(format!("  {comment}"))
                                    .font(egui::FontId::monospace(13.5))
                                    .color(pal.token_color(TokKind::Comment)),
                            );
                        }
                    });
                    // Apply after the row closure pieces: store intent.
                    if let Some(addr) = toggled_bp {
                        self.pending_bp_toggle = Some(addr);
                    }
                    // row click intent captured via clicked_ins handling below
                    if let Some(r) = clicked_ins {
                        self.pending_ins_click = Some(r);
                    }
                }
            });
            if self.scroll_listing {
                self.scroll_listing = false;
            }
        });
        if let Some(addr) = self.pending_bp_toggle.take() {
            self.toggle_breakpoint_at(addr);
        }
        if let Some(r) = self.pending_ins_click.take() {
            if r.jump_on_apply {
                if let Some(t) = r.target {
                    self.jump_to_addr(t);
                }
            } else {
                self.selected_disasm = Some(r.addr);
                self.selected_pseudo = self
                    .display_lines
                    .iter()
                    .rposition(|l| l.addr.is_some_and(|a| a <= r.addr));
            }
        }
    }

    fn ssa_view(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let Some(func) = self.db.functions.get(self.current).cloned() else {
            ui.label("no function selected");
            return;
        };
        let lines = crate::decompilers::decompile_ssa_lines(&func);
        egui::ScrollArea::both()
            .id_salt("ssa_view")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                for line in lines {
                    ui.label(
                        egui::RichText::new(line)
                            .font(egui::FontId::monospace(13.5))
                            .color(pal.plain()),
                    );
                }
            });
    }

    fn hex_view(&mut self, ui: &mut egui::Ui, pal: Palette) {
        let func = self.db.functions[self.current].clone();
        let bias = self.debugger.as_ref().map(|d| d.load_bias).unwrap_or(0);
        let dbg_rip_static = self.dbg_regs.as_ref().map(|r| r.rip.wrapping_sub(bias));
        // Prefer the segment holding RIP so a stop into another segment
        // still lands in view; fall back to the current function's segment.
        let Some(seg) = dbg_rip_static
            .and_then(|rip| self.db.segments.iter().find(|s| s.contains(rip)))
            .or_else(|| self.db.segments.iter().find(|s| s.contains(func.addr)))
            .cloned()
        else {
            self.hex_scroll_once = false;
            ui.label("no segment for this function");
            return;
        };
        let rip_offset = dbg_rip_static
            .filter(|rip| seg.contains(*rip))
            .map(|rip| (rip - seg.addr) as usize);
        let rip_len = dbg_rip_static
            .and_then(|rip| func.instructions.iter().find(|i| i.addr == rip))
            .map(|ins| ins.bytes.len())
            .filter(|&n| n > 0)
            .unwrap_or(1);
        let rip_bg = if pal.dark {
            egui::Color32::from_rgb(0x8A, 0x24, 0x24)
        } else {
            egui::Color32::from_rgb(0xF8, 0xCB, 0xCB)
        };
        if let Some(rip) = dbg_rip_static.filter(|rip| seg.contains(*rip)) {
            ui.label(
                egui::RichText::new(format!("RIP 0x{rip:X}"))
                    .font(egui::FontId::monospace(13.5))
                    .strong()
                    .color(egui::Color32::from_rgb(0xD0, 0x30, 0x30)),
            );
        }
        // One-shot scroll to the RIP row on a debugger stop: the rows are
        // virtualized (show_rows), so set the offset before the range is
        // computed, mirroring `listing_view`; the row is centered below.
        let scroll_offset = if self.hex_scroll_once {
            rip_offset.map(|off| ((off / 16) as f32) * 19.0)
        } else {
            None
        };
        let rows = seg.data.len().div_ceil(16);
        let mut area = egui::ScrollArea::both()
            .id_salt("hexview")
            .auto_shrink([false, false]);
        if let Some(y) = scroll_offset {
            area = area.vertical_scroll_offset(y);
        }
        area.show_rows(ui, 19.0, rows, |ui, range| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for row in range {
                let rect = egui::Rect::from_min_size(
                    ui.cursor().min,
                    egui::vec2(ui.available_width(), 19.0),
                );
                if self.hex_scroll_once && rip_offset.is_some_and(|off| off / 16 == row) {
                    ui.scroll_to_rect(rect, Some(egui::Align::Center));
                }
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    // Debugger RIP row marker; the blank keeps columns aligned.
                    if rip_offset.is_some_and(|off| off / 16 == row) {
                        ui.label(
                            egui::RichText::new("->")
                                .font(egui::FontId::monospace(13.5))
                                .color(egui::Color32::from_rgb(0xD0, 0x30, 0x30)),
                        );
                    } else {
                        ui.label(egui::RichText::new("  ").font(egui::FontId::monospace(13.5)));
                    }
                    let base = seg.addr + (row * 16) as u64;
                    ui.label(
                        egui::RichText::new(format!("{base:08X}  "))
                            .font(egui::FontId::monospace(13.5))
                            .color(if pal.dark {
                                egui::Color32::from_gray(140)
                            } else {
                                egui::Color32::from_gray(120)
                            }),
                    );
                    let mut ascii = String::new();
                    for i in 0..16 {
                        let off = row * 16 + i;
                        let Some(&b) = seg.data.get(off) else {
                            ascii.push(' ');
                            ui.label(
                                egui::RichText::new("   ").font(egui::FontId::monospace(13.5)),
                            );
                            continue;
                        };
                        let addr = seg.addr + off as u64;
                        let selected = self.selected_disasm == Some(addr);
                        let mut rich = egui::RichText::new(format!("{b:02X}"))
                            .font(egui::FontId::monospace(13.5))
                            .color(pal.plain());
                        let is_rip_byte =
                            rip_offset.is_some_and(|start| off >= start && off < start + rip_len);
                        if is_rip_byte {
                            rich = rich.background_color(rip_bg);
                        } else if selected {
                            rich = rich.background_color(pal.selection_bg());
                        }
                        let resp = ui.add(egui::Label::new(rich).sense(egui::Sense::click()));
                        if resp.clicked() {
                            self.pending_hex_addr = Some(addr);
                        }
                        ui.label(egui::RichText::new(" ").font(egui::FontId::monospace(13.5)));
                        ascii.push(if b.is_ascii_graphic() || b == b' ' {
                            b as char
                        } else {
                            '.'
                        });
                    }
                    ui.label(
                        egui::RichText::new(format!("  {ascii}"))
                            .font(egui::FontId::monospace(13.5))
                            .color(pal.plain()),
                    );
                });
            }
        });
        self.hex_scroll_once = false;
        if let Some(addr) = self.pending_hex_addr.take() {
            self.selected_disasm = Some(addr);
            self.selected_pseudo = self
                .display_lines
                .iter()
                .rposition(|l| l.addr.is_some_and(|a| a <= addr));
        }
        // Inspector readout under the hex rows. The cursor is the single
        // selected byte (`selected_disasm`, set by a hex click above and
        // by listing/pseudocode/debug-stop navigation); with no such
        // cursor in this segment it falls back to a stopped RIP, and is
        // hidden otherwise. Bytes come from the same segment slice the
        // rows render, at the same `addr - seg.addr` offset: numeric
        // fields use up to 8 bytes, ascii up to 16 (see `inspect_bytes`).
        let cursor = self
            .selected_disasm
            .filter(|addr| seg.contains(*addr))
            .or_else(|| dbg_rip_static.filter(|rip| seg.contains(*rip)));
        if let Some(cursor) = cursor {
            let offset = (cursor - seg.addr) as usize;
            let end = (offset + 16).min(seg.data.len());
            let bytes = seg.data.get(offset..end).unwrap_or(&[]);
            let parts: Vec<String> = inspect_bytes(bytes)
                .into_iter()
                .map(|(label, value)| format!("{label} {value}"))
                .collect();
            ui.separator();
            ui.label(
                egui::RichText::new(format!("0x{cursor:08X}: {}", parts.join(" | ")))
                    .font(egui::FontId::monospace(13.5))
                    .color(pal.plain()),
            );
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.dialog.take() else {
            return;
        };
        let focus_dialog = self.focus_dialog_once;
        self.focus_dialog_once = false;
        // We take ownership each frame and put it back unless closed.
        let mut dialog = dialog;
        let mut close = false;
        // `egui::Window::open` hides the window when the bool is false, so the
        // per-frame close-request flag above cannot double as its open flag.
        let mut open = true;
        match &mut dialog {
            Dialog::About => {
                let mut close_clicked = false;
                egui::Window::new("About DecompilationCraft")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label("An IDA Pro + Ghidra style decompiler and debugger look-alike in Rust + egui.");
                        ui.label("Not affiliated with Hex-Rays SA or the NSA Ghidra project.");
                        ui.label("Modules: formats (ELF/PE/Mach-O/COFF/ECOFF/a.out/raw), isa (x86-64/AArch64/MIPS), decompiler backends (Hex-Rays style, Ghidra style, C++, Java, C#, VB6), LibMatch signatures, DWARF/PDB symbols, IDA/Hex-Rays-shaped plugin host, Linux ptrace debugger.");
                        if ui.button("Close").clicked() {
                            close_clicked = true;
                        }
                    });
                if close_clicked {
                    close = true;
                }
            }
            Dialog::Jump { input } => {
                let mut go = false;
                egui::Window::new("Jump to address")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label("Address (hex or decimal):");
                        let resp = ui.add(egui::TextEdit::singleline(input));
                        if focus_dialog {
                            resp.request_focus();
                        }
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            go = true;
                        }
                        if ui.button("Go").clicked() {
                            go = true;
                        }
                    });
                if go {
                    if let Some(addr) = parse_hex(input) {
                        self.jump_to_addr(addr);
                    } else {
                        self.status = format!("bad address: {input}");
                    }
                    close = true;
                }
            }
            Dialog::Find { input } => {
                let mut go = false;
                egui::Window::new("Find in pseudocode")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        let resp = ui.add(egui::TextEdit::singleline(input));
                        if focus_dialog {
                            resp.request_focus();
                        }
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            go = true;
                        }
                        if ui.button("Find next").clicked() {
                            go = true;
                        }
                    });
                if go {
                    self.find_query = input.clone();
                    self.find_next();
                    close = true;
                }
            }
            Dialog::FindBytes {
                input,
                ascii,
                error,
            } => {
                let mut go = false;
                let mut cancel_clicked = false;
                egui::Window::new("Find bytes")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label("Pattern (hex bytes; ?? = wildcard, e.g. 48 8B ?? 05):");
                        let resp = ui.add(egui::TextEdit::singleline(input).desired_width(300.0));
                        if focus_dialog {
                            resp.request_focus();
                        }
                        ui.checkbox(ascii, "ASCII text (?? = wildcard)");
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            go = true;
                        }
                        if !error.is_empty() {
                            ui.label(
                                egui::RichText::new(error.as_str())
                                    .color(ui.visuals().error_fg_color),
                            );
                        }
                        ui.horizontal(|ui| {
                            if ui.button("Find").clicked() {
                                go = true;
                            }
                            if ui.button("Cancel").clicked() {
                                cancel_clicked = true;
                            }
                        });
                    });
                if cancel_clicked {
                    close = true;
                }
                if go {
                    match self.find_bytes_text(input.trim(), *ascii) {
                        Ok(Some(_)) => close = true,
                        Ok(None) => {
                            *error = "pattern not found".to_string();
                            self.status = "bytes not found".to_string();
                        }
                        Err(e) => {
                            *error = e.clone();
                            self.status = format!("find bytes: {e}");
                        }
                    }
                }
            }
            Dialog::Patch { addr, hex, error } => {
                let mut apply = false;
                let mut cancel_clicked = false;
                let isa = self.db.isa.clone();
                let assembler = self
                    .db
                    .assembler
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());
                egui::Window::new("Patch bytes")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label("Address (hex or decimal):");
                        let addr_resp =
                            ui.add(egui::TextEdit::singleline(addr).desired_width(180.0));
                        if focus_dialog {
                            addr_resp.request_focus();
                        }
                        ui.label(
                            "Hex bytes (contiguous or space/comma separated, optional 0x prefix):",
                        );
                        let hex_resp = ui.add(egui::TextEdit::singleline(hex).desired_width(360.0));
                        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (addr_resp.lost_focus() || hex_resp.lost_focus()) && enter {
                            apply = true;
                        }
                        ui.label(
                            egui::RichText::new(format!("ISA: {isa} | Assembler: {assembler}"))
                                .weak(),
                        );
                        ui.label(
                            egui::RichText::new(
                                "No instruction encoder is available in this build; enter raw instruction bytes to patch.",
                            )
                            .weak(),
                        );
                        if !error.is_empty() {
                            ui.label(
                                egui::RichText::new(error.as_str())
                                    .color(ui.visuals().error_fg_color),
                            );
                        }
                        ui.horizontal(|ui| {
                            if ui.button("Apply patch").clicked() {
                                apply = true;
                            }
                            if ui.button("Cancel").clicked() {
                                cancel_clicked = true;
                            }
                        });
                    });
                if cancel_clicked {
                    close = true;
                }
                if apply {
                    let addr_text = addr.trim().to_string();
                    let hex_text = hex.trim().to_string();
                    match self.apply_patch_text(&addr_text, &hex_text) {
                        Ok(_) => close = true,
                        Err(e) => {
                            *error = e.clone();
                            self.status = format!("patch failed: {e}");
                        }
                    }
                }
            }
            Dialog::EditMemory { addr, data, error } => {
                let mut apply = false;
                let mut cancel_clicked = false;
                egui::Window::new("Edit memory")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label("Address (static; load bias is applied):");
                        let addr_resp =
                            ui.add(egui::TextEdit::singleline(addr).desired_width(180.0));
                        if focus_dialog {
                            addr_resp.request_focus();
                        }
                        ui.label("Bytes (hex, e.g. 90 cc 0x00):");
                        let data_resp =
                            ui.add(egui::TextEdit::singleline(data).desired_width(360.0));
                        if (addr_resp.lost_focus() || data_resp.lost_focus())
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                        {
                            apply = true;
                        }
                        ui.label(
                            egui::RichText::new(
                                "Writes through Debugger::write_memory; gdbstub backend only (native backends report unsupported).",
                            )
                            .weak(),
                        );
                        if !error.is_empty() {
                            ui.label(
                                egui::RichText::new(error.as_str())
                                    .color(ui.visuals().error_fg_color),
                            );
                        }
                        ui.horizontal(|ui| {
                            if ui.button("Write").clicked() {
                                apply = true;
                            }
                            if ui.button("Cancel").clicked() {
                                cancel_clicked = true;
                            }
                        });
                    });
                if cancel_clicked {
                    close = true;
                }
                if apply {
                    let addr_text = addr.clone();
                    let data_text = data.clone();
                    match self.write_memory_from_ui(&addr_text, &data_text) {
                        Ok(()) => close = true,
                        Err(e) => {
                            *error = e.clone();
                        }
                    }
                }
            }
            Dialog::ConnectGdb {
                addr,
                arch,
                launch_cmd,
            } => {
                let mut connect = false;
                egui::Window::new("Connect QEMU (gdbstub)")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label("Host:port (QEMU -g / -s):");
                        let resp = ui.add(egui::TextEdit::singleline(addr).desired_width(260.0));
                        if focus_dialog {
                            resp.request_focus();
                        }
                        ui.label("Architecture (x86_64 or aarch64):");
                        ui.add(egui::TextEdit::singleline(arch).desired_width(120.0));
                        ui.label("Launch QEMU command (optional, run manually):");
                        ui.add(egui::TextEdit::singleline(launch_cmd).desired_width(420.0));
                        ui.label(
                            egui::RichText::new(
                                "Example: qemu-system-x86_64 -gdb tcp::1234 -S -kernel ...",
                            )
                            .weak(),
                        );
                        if ui.button("Connect").clicked() {
                            connect = true;
                        }
                    });
                if connect {
                    let addr = addr.trim().to_string();
                    let arch = arch.trim().to_string();
                    let _launch_cmd = launch_cmd.trim().to_string();
                    self.connect_gdb(addr, arch);
                    close = true;
                }
            }
            Dialog::AttachPid { input } => {
                let mut attach = false;
                egui::Window::new("Attach by PID")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label("PID:");
                        let resp =
                            ui.add(egui::TextEdit::singleline(input).desired_width(160.0));
                        if focus_dialog {
                            resp.request_focus();
                        }
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            attach = true;
                        }
                        ui.label(
                            egui::RichText::new(
                                "Linux ptrace backend; the process must be attached by the same user or root.",
                            )
                            .weak(),
                        );
                        if ui.button("Attach").clicked() {
                            attach = true;
                        }
                    });
                if attach {
                    match input.trim().parse::<i32>() {
                        Ok(pid) => {
                            self.attach_debugger(pid);
                            close = true;
                        }
                        Err(_) => {
                            self.status = format!("bad pid: {}", input.trim());
                        }
                    }
                }
            }
            Dialog::AssemblerOverride { input } => {
                let auto = self
                    .auto_assembler
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());
                let mut apply = false;
                let mut auto_clear = false;
                let mut cancel_clicked = false;
                const PRESETS: &[&str] = &[
                    "GNU AS",
                    "LLVM / Clang 'as'",
                    "MASM",
                    "NASM",
                    "FASM",
                    "TASM",
                ];
                egui::Window::new("Assembler override")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label("Assembler name (blank = auto-detect):");
                        let resp = ui.add(egui::TextEdit::singleline(input).desired_width(300.0));
                        if focus_dialog {
                            resp.request_focus();
                        }
                        ui.label(egui::RichText::new(format!("Auto-detected: {auto}")).weak());
                        ui.label(
                            egui::RichText::new("Recognized labels (free text also allowed):")
                                .weak(),
                        );
                        ui.horizontal_wrapped(|ui| {
                            for preset in PRESETS {
                                if ui.button(*preset).clicked() {
                                    *input = (*preset).to_string();
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            if ui.button("OK").clicked() {
                                apply = true;
                            }
                            if ui.button("Auto").clicked() {
                                auto_clear = true;
                            }
                            if ui.button("Cancel").clicked() {
                                cancel_clicked = true;
                            }
                        });
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            apply = true;
                        }
                    });
                if cancel_clicked {
                    close = true;
                }
                if auto_clear {
                    self.apply_assembler_override_input("");
                    close = true;
                } else if apply && self.apply_assembler_override_input(input) {
                    close = true;
                }
            }
            Dialog::Rename {
                func_addr,
                original,
                input,
                is_function,
            } => {
                let original = original.clone();
                let is_function = *is_function;
                let mut apply = false;
                egui::Window::new("Rename identifier")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label(format!("Rename {original} to:"));
                        let resp = ui.add(egui::TextEdit::singleline(input));
                        if focus_dialog {
                            resp.request_focus();
                        }
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            apply = true;
                        }
                        if ui.button("OK").clicked() {
                            apply = true;
                        }
                    });
                if apply {
                    let new = input.trim().to_string();
                    if !new.is_empty() && new != original {
                        if is_function {
                            self.renames.insert(original.clone(), new.clone());
                        } else {
                            let addr = *func_addr;
                            self.var_renames
                                .insert((addr, original.clone()), new.clone());
                        }
                        self.log(&format!("[rename] {original} -> {new}"));
                        self.selected_ident = Some(original);
                        self.status = format!("renamed to {new}");
                    }
                    close = true;
                }
            }
            Dialog::Retype {
                func_addr,
                var,
                input,
            } => {
                let var = var.clone();
                let mut apply = false;
                egui::Window::new("Retype variable")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label(format!("Type for {var}:"));
                        let resp = ui.add(egui::TextEdit::singleline(input));
                        if focus_dialog {
                            resp.request_focus();
                        }
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            apply = true;
                        }
                        if ui.button("OK").clicked() {
                            apply = true;
                        }
                    });
                if apply {
                    let new_type = input.trim().to_string();
                    if new_type.is_empty() {
                        self.status = "empty type not applied".to_string();
                    } else {
                        self.retypes
                            .insert((*func_addr, var.clone()), new_type.clone());
                        self.log(&format!("[retype] {var} -> {new_type}"));
                        close = true;
                    }
                }
            }
            Dialog::Plugins => {
                egui::Window::new("Plugins")
                    .open(&mut open)
                    .show(ctx, |ui| {
                        for (name, version, kind, enabled) in self.host.names() {
                            let mut on = enabled;
                            if ui
                                .checkbox(&mut on, format!("{name} v{version} ({kind})"))
                                .changed()
                            {
                                self.host.set_enabled(&name, on);
                                self.pending_recompute = true;
                            }
                        }
                        if ui.button("Run banner plugin").clicked() {
                            let lines = self.host.run_plugin("banner");
                            self.output.extend(lines);
                        }
                        if ui.button("Load native plugin...").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("Native plugin", &["so", "dll", "dylib"])
                                .pick_file()
                            {
                                let is_pe = plugin_is_pe(&path);
                                let via_wine = if is_pe { " via Wine shim" } else { "" };
                                match if is_pe {
                                    self.host.load_wine(&path)
                                } else {
                                    self.host.load_native(&path)
                                } {
                                    Ok(name) => {
                                        self.log(&format!("[Plugin] loaded {name}{via_wine}"));
                                        let pctx = PluginContext::from_db(&self.db);
                                        let msgs = self.host.init_all(&pctx);
                                        self.output.extend(msgs);
                                        self.pending_recompute = true;
                                    }
                                    Err(e) => {
                                        self.log(&format!("[Plugin] load failed{via_wine}: {e}"))
                                    }
                                }
                            }
                        }
                    });
            }
        }
        if !open {
            close = true;
        }
        if !close {
            self.dialog = Some(dialog);
        }
        if self.pending_recompute {
            self.pending_recompute = false;
            self.compute_display_lines();
        }
    }
}

/// Apply one header/source file to `db`, dispatched by extension
/// (mirrors the CLI `--header` dispatch in `main.rs`). Returns the
/// parser's log lines; on error `db` is untouched by that parser.
fn apply_header_file(db: &mut Database, path: &Path) -> Result<Vec<String>, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "h" | "hh" | "hpp" | "hxx" | "c" | "cpp" | "cc" | "cxx" => {
            crate::symbols::cheader::apply_cheader(db, path)
        }
        "cs" => crate::symbols::csheader::apply_cs_header(db, path),
        "pas" | "pp" | "inc" => crate::symbols::pascalheader::apply_pascal_header(db, path),
        "ads" | "ada" => crate::symbols::adaheader::apply_ada_header(db, path),
        "go" => crate::symbols::goheader::apply_go_header(db, path),
        "rs" => crate::symbols::rustheader::apply_rust_header(db, path),
        _ => Err(format!(
            "unsupported extension '.{ext}' (supported: .h, .hh, .hpp, .hxx, .c, .cpp, \
             .cc, .cxx, .cs, .pas, .pp, .inc, .ads, .ada, .go, .rs)"
        )),
    }
}

fn plugin_is_pe(path: &Path) -> bool {
    #[cfg(not(windows))]
    if path
        .extension()
        .map_or(false, |ext| ext.eq_ignore_ascii_case("dll"))
    {
        return true;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file.take(4096).read_to_end(&mut bytes).is_err() {
        return false;
    }
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let Some(pe_end) = pe_off.checked_add(4) else {
        return false;
    };
    bytes.get(pe_off..pe_end) == Some(b"PE\0\0")
}

#[derive(Clone, Copy)]
struct InstructionRef {
    addr: u64,
    target: Option<u64>,
    jump_on_apply: bool,
}

pub fn render_pseudocode_for(
    db: &Database,
    backend_id: &str,
    func: &crate::model::Function,
) -> Vec<PseudoLine> {
    crate::decompilers::by_id(backend_id).decompile(db, func)
}

pub fn export_function_pseudocode_text(lines: &[PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn export_all_decompiled_text(db: &Database, backend_id: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "/* {} ({}, {}) backend={} */\n\n",
        db.title, db.format, db.arch, backend_id
    ));
    for func in &db.functions {
        out.push_str(&format!("/* === {} @ {:#X} === */\n", func.name, func.addr));
        let lines = render_pseudocode_for(db, backend_id, func);
        for line in &lines {
            out.push_str(&line.plain());
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

/// Export all functions using the pseudocode already stored in `db` (e.g. after
/// `redecompile_with_plugins`). Preserves indentation via `PseudoLine::plain()`.
pub fn export_db_decompiled_text(db: &Database, backend_id: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "/* {} ({}, {}) backend={} */\n\n",
        db.title, db.format, db.arch, backend_id
    ));
    for func in &db.functions {
        out.push_str(&format!("/* === {} @ {:#X} === */\n", func.name, func.addr));
        for line in &func.pseudo {
            out.push_str(&line.plain());
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(&mut o, "\\u{:04X}", c as u32);
            }
            c => o.push(c),
        }
    }
    o
}

pub fn export_all_decompiled_json(db: &Database, backend_id: &str) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"title\": \"{}\",\n", json_escape(&db.title)));
    out.push_str(&format!("  \"format\": \"{}\",\n", json_escape(&db.format)));
    out.push_str(&format!("  \"arch\": \"{}\",\n", json_escape(&db.arch)));
    out.push_str(&format!("  \"isa\": \"{}\",\n", json_escape(&db.isa)));
    out.push_str(&format!(
        "  \"backend\": \"{}\",\n",
        json_escape(backend_id)
    ));
    out.push_str("  \"functions\": [\n");
    for (i, func) in db.functions.iter().enumerate() {
        let lines = render_pseudocode_for(db, backend_id, func);
        let pseudo_text = export_function_pseudocode_text(&lines);
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"name\": \"{}\",\n",
            json_escape(&func.name)
        ));
        out.push_str(&format!("      \"addr\": \"0x{:X}\",\n", func.addr));
        out.push_str(&format!("      \"end\": \"0x{:X}\",\n", func.end));
        out.push_str(&format!(
            "      \"prototype\": \"{}\",\n",
            json_escape(&func.prototype)
        ));
        out.push_str("      \"pseudocode\": [\n");
        for (j, line) in lines.iter().enumerate() {
            let comma = if j + 1 < lines.len() { "," } else { "" };
            out.push_str(&format!(
                "        \"{}\"{}\n",
                json_escape(&line.plain()),
                comma
            ));
        }
        out.push_str("      ],\n");
        out.push_str(&format!(
            "      \"pseudocode_text\": \"{}\"\n",
            json_escape(&pseudo_text)
        ));
        let comma = if i + 1 < db.functions.len() { "," } else { "" };
        out.push_str(&format!("    }}{}\n", comma));
    }
    out.push_str("  ]\n}\n");
    out
}

/// Export all functions as JSON using pseudocode already stored in `db`.
pub fn export_db_decompiled_json(db: &Database, backend_id: &str) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"title\": \"{}\",\n", json_escape(&db.title)));
    out.push_str(&format!("  \"format\": \"{}\",\n", json_escape(&db.format)));
    out.push_str(&format!("  \"arch\": \"{}\",\n", json_escape(&db.arch)));
    out.push_str(&format!("  \"isa\": \"{}\",\n", json_escape(&db.isa)));
    out.push_str(&format!(
        "  \"backend\": \"{}\",\n",
        json_escape(backend_id)
    ));
    out.push_str("  \"functions\": [\n");
    for (i, func) in db.functions.iter().enumerate() {
        let pseudo_text = export_function_pseudocode_text(&func.pseudo);
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"name\": \"{}\",\n",
            json_escape(&func.name)
        ));
        out.push_str(&format!("      \"addr\": \"0x{:X}\",\n", func.addr));
        out.push_str(&format!("      \"end\": \"0x{:X}\",\n", func.end));
        out.push_str(&format!(
            "      \"prototype\": \"{}\",\n",
            json_escape(&func.prototype)
        ));
        out.push_str("      \"pseudocode\": [\n");
        for (j, line) in func.pseudo.iter().enumerate() {
            let comma = if j + 1 < func.pseudo.len() { "," } else { "" };
            out.push_str(&format!(
                "        \"{}\"{}\n",
                json_escape(&line.plain()),
                comma
            ));
        }
        out.push_str("      ],\n");
        out.push_str(&format!(
            "      \"pseudocode_text\": \"{}\"\n",
            json_escape(&pseudo_text)
        ));
        let comma = if i + 1 < db.functions.len() { "," } else { "" };
        out.push_str(&format!("    }}{}\n", comma));
    }
    out.push_str("  ]\n}\n");
    out
}

pub fn parse_hex(text: &str) -> Option<u64> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Ok(v) = t.parse::<u64>() {
        Some(v)
    } else {
        u64::from_str_radix(t, 16).ok()
    }
}

/// Parse hex bytes for the debugger "Edit memory" dialog: contiguous
/// or whitespace/comma-separated pairs, optional `0x` prefix.
pub fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::new();
    for token in text.split(|c: char| c.is_whitespace() || c == ',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let digits = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid hex byte '{token}'"));
        }
        cleaned.push_str(digits);
    }
    if cleaned.is_empty() {
        return Err("no bytes given".to_string());
    }
    if cleaned.len() % 2 != 0 {
        return Err(format!("odd number of hex digits ({})", cleaned.len()));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let mut i = 0;
    while i < cleaned.len() {
        out.push(
            u8::from_str_radix(&cleaned[i..i + 2], 16)
                .map_err(|_| format!("invalid hex byte '{}'", &cleaned[i..i + 2]))?,
        );
        i += 2;
    }
    Ok(out)
}

fn strip_protocol_prefix(msg: &str, prefix: &str) -> String {
    msg.strip_prefix(prefix).unwrap_or(msg).to_string()
}

fn ascii_pattern_to_hex(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty pattern".to_string());
    }
    if !trimmed.is_ascii() {
        return Err("ASCII pattern must contain only ASCII characters".to_string());
    }
    let bytes = trimmed.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'?' && i + 1 < bytes.len() && bytes[i + 1] == b'?' {
            tokens.push("??".to_string());
            i += 2;
        } else {
            tokens.push(format!("{:02X}", bytes[i]));
            i += 1;
        }
    }
    Ok(tokens.join(" "))
}

fn segment_bytes(segments: &[Segment], addr: u64, len: usize) -> Vec<u8> {
    for seg in segments {
        if seg.contains(addr) {
            let off = (addr - seg.addr) as usize;
            let end = (off + len).min(seg.data.len());
            return seg.data[off..end].to_vec();
        }
    }
    Vec::new()
}

impl eframe::App for DecompApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw_window(ui, desktop::system_theme);
    }

    // eframe 0.37 without the `glow` feature (Cargo.toml uses default
    // features: wgpu, no glow) declares `fn on_exit(&mut self)`.
    fn on_exit(&mut self) {
        self.save_settings();
    }

    /// The menu bar, toolbar and code views have no panel behind them, so
    /// this is their background (same as HexCraft).
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }
}
