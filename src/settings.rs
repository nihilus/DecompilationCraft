//! User settings persistence (theme, backend, view, panes, window size).
//!
//! Hand-rolled line format like `project.rs` (no serde dependency):
//! one `key\tvalue` per line, UTF-8, unknown keys/lines ignored.
//! ```text
//! theme\tsystem|dark|light
//! backend\t<decompiler id>
//! syntax\t0|1
//! att_syntax\t0|1
//! assembler_override\t<assembler name, empty or absent = auto-detect>
//! view\tpseudocode|listing|hex|ssa
//! show_functions\t0|1
//! show_output\t0|1
//! show_types\t0|1
//! window_w\t<u32, 0 = unset>
//! window_h\t<u32, 0 = unset>
//! bookmark\t<HEX addr>   (repeated, sorted; one per bookmark)
//! deopt_<key>\t<value>    (decompiler options; see
//!                          `decompiler::options::DecompilerOptions`)
//! ```
//!
//! File location, in resolution order (see [`path_from_env`]):
//! `$DC_SETTINGS`, else `$XDG_CONFIG_HOME/decompilation-craft/settings.txt`,
//! else `$HOME/.config/decompilation-craft/settings.txt`, else
//! `./.decompilation-craft-settings.txt`.
//!
//! [`load`](Settings::load) never fails: a missing file or a malformed
//! line yields the default for that field only.

use crate::decompiler::options::DecompilerOptions;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub theme: String,
    pub backend: String,
    pub syntax: bool,
    pub att_syntax: bool,
    pub assembler_override: Option<String>,
    pub view: String,
    pub show_functions: bool,
    pub show_output: bool,
    pub show_types: bool,
    pub window_w: u32,
    pub window_h: u32,
    pub bookmarks: Vec<u64>,
    pub decompiler_options: DecompilerOptions,
}

impl Settings {
    pub fn defaults() -> Self {
        Self {
            theme: "system".to_string(),
            backend: "hexrays".to_string(),
            syntax: true,
            att_syntax: false,
            assembler_override: None,
            view: "pseudocode".to_string(),
            show_functions: true,
            show_output: true,
            show_types: true,
            window_w: 0,
            window_h: 0,
            bookmarks: Vec::new(),
            decompiler_options: DecompilerOptions::defaults(),
        }
    }

    /// Load from `path`; missing/unreadable file or malformed lines fall
    /// back to [`defaults`](Self::defaults) per field. Never panics.
    pub fn load(path: &Path) -> Self {
        let mut settings = Self::defaults();
        let Ok(text) = std::fs::read_to_string(path) else {
            return settings;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Tab is the written separator; `=` is tolerated on read.
            let Some((key, value)) = line.split_once('\t').or_else(|| line.split_once('=')) else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "theme" => {
                    let v = value.to_ascii_lowercase();
                    if matches!(v.as_str(), "system" | "dark" | "light") {
                        settings.theme = v;
                    }
                }
                "backend" => {
                    if !value.is_empty() {
                        settings.backend = value.to_string();
                    }
                }
                "syntax" => {
                    if let Some(b) = parse_bool(value) {
                        settings.syntax = b;
                    }
                }
                "att_syntax" => {
                    if let Some(b) = parse_bool(value) {
                        settings.att_syntax = b;
                    }
                }
                "assembler_override" => {
                    if value.is_empty() {
                        settings.assembler_override = None;
                    } else if let Some(name) = validate_assembler_override(value) {
                        settings.assembler_override = Some(name);
                    }
                }
                "view" => {
                    let v = value.to_ascii_lowercase();
                    if matches!(v.as_str(), "pseudocode" | "listing" | "hex" | "ssa") {
                        settings.view = v;
                    }
                }
                "show_functions" => {
                    if let Some(b) = parse_bool(value) {
                        settings.show_functions = b;
                    }
                }
                "show_output" => {
                    if let Some(b) = parse_bool(value) {
                        settings.show_output = b;
                    }
                }
                "show_types" => {
                    if let Some(b) = parse_bool(value) {
                        settings.show_types = b;
                    }
                }
                "window_w" => {
                    if let Ok(n) = value.parse::<u32>() {
                        settings.window_w = n;
                    }
                }
                "window_h" => {
                    if let Ok(n) = value.parse::<u32>() {
                        settings.window_h = n;
                    }
                }
                "bookmark" => {
                    let hex = value
                        .strip_prefix("0x")
                        .or_else(|| value.strip_prefix("0X"))
                        .unwrap_or(value);
                    if let Ok(addr) = u64::from_str_radix(hex, 16) {
                        settings.bookmarks.push(addr);
                    }
                }
                _ if key.starts_with("deopt_") => {
                    // Malformed/unknown deopt keys keep the default
                    // for that field (apply validates before assigning).
                    let _ = settings
                        .decompiler_options
                        .apply_key_value(&key["deopt_".len()..], value);
                }
                _ => {}
            }
        }
        settings.bookmarks.sort_unstable();
        settings.bookmarks.dedup();
        settings
    }

    /// Write settings to `path`, creating parent directories as needed.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_text())
    }

    fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("theme\t{}\n", self.theme));
        out.push_str(&format!("backend\t{}\n", self.backend));
        out.push_str(&format!("syntax\t{}\n", self.syntax as u8));
        out.push_str(&format!("att_syntax\t{}\n", self.att_syntax as u8));
        if let Some(name) =
            validate_assembler_override(self.assembler_override.as_deref().unwrap_or(""))
        {
            out.push_str(&format!("assembler_override\t{name}\n"));
        }
        out.push_str(&format!("view\t{}\n", self.view));
        out.push_str(&format!("show_functions\t{}\n", self.show_functions as u8));
        out.push_str(&format!("show_output\t{}\n", self.show_output as u8));
        out.push_str(&format!("show_types\t{}\n", self.show_types as u8));
        out.push_str(&format!("window_w\t{}\n", self.window_w));
        out.push_str(&format!("window_h\t{}\n", self.window_h));
        let mut bookmarks = self.bookmarks.clone();
        bookmarks.sort_unstable();
        bookmarks.dedup();
        for addr in bookmarks {
            out.push_str(&format!("bookmark\t{addr:X}\n"));
        }
        let d = &self.decompiler_options;
        out.push_str(&format!(
            "deopt_max_instructions_per_function\t{}\n",
            d.max_instructions_per_function
        ));
        out.push_str(&format!(
            "deopt_jumptable_recovery\t{}\n",
            d.jumptable_recovery as u8
        ));
        out.push_str(&format!(
            "deopt_simplify_passes\t{}\n",
            d.simplify_passes as u8
        ));
        out.push_str(&format!("deopt_goto_folds\t{}\n", d.goto_folds as u8));
        out.push_str(&format!(
            "deopt_dwarf_macro_names\t{}\n",
            d.dwarf_macro_names as u8
        ));
        out.push_str(&format!(
            "deopt_dwarf_locals_as_params\t{}\n",
            d.dwarf_locals_as_params as u8
        ));
        out.push_str(&format!(
            "deopt_file_line_comments\t{}\n",
            d.file_line_comments as u8
        ));
        out.push_str(&format!("deopt_indent_width\t{}\n", d.indent_width));
        out.push_str(&format!(
            "deopt_eliminate_unreachable_code\t{}\n",
            d.eliminate_unreachable_code as u8
        ));
        out.push_str(&format!(
            "deopt_integer_format\t{}\n",
            d.integer_format.as_str()
        ));
        out.push_str(&format!("deopt_brace_style\t{}\n", d.brace_style.as_str()));
        out.push_str(&format!(
            "deopt_comment_style\t{}\n",
            d.comment_style.as_str()
        ));
        out.push_str(&format!(
            "deopt_max_jump_table_entries\t{}\n",
            d.max_jump_table_entries
        ));
        out
    }

    /// Settings file path, in resolution order:
    /// 1. `$DC_SETTINGS` if set and non-empty;
    /// 2. `$XDG_CONFIG_HOME/decompilation-craft/settings.txt` if
    ///    `XDG_CONFIG_HOME` is set and non-empty;
    /// 3. `$HOME/.config/decompilation-craft/settings.txt` if `HOME`
    ///    is set and non-empty;
    /// 4. `./.decompilation-craft-settings.txt`.
    pub fn path_from_env() -> PathBuf {
        path_from_env_vars(|name| std::env::var_os(name))
    }

    /// Validated assembler override, or `None` for auto-detection.
    pub fn assembler_override(&self) -> Option<&str> {
        self.assembler_override.as_deref()
    }

    /// Set the assembler override from user input (empty clears it).
    /// Returns `false` if the value is not printable ASCII of at most
    /// [`ASSEMBLER_OVERRIDE_MAX_LEN`] bytes.
    pub fn set_assembler_override(&mut self, value: &str) -> bool {
        if value.trim().is_empty() {
            self.assembler_override = None;
            return true;
        }
        let Some(name) = validate_assembler_override(value) else {
            return false;
        };
        self.assembler_override = Some(name);
        true
    }

    /// Apply the override to a loaded database, keeping the detected
    /// assembler when no override is set.
    pub fn apply_assembler_override(&self, db: &mut crate::model::Database) {
        if let Some(name) = self.assembler_override() {
            db.assembler = Some(name.to_string());
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self::defaults()
    }
}

/// Maximum length of a persisted assembler override name.
pub const ASSEMBLER_OVERRIDE_MAX_LEN: usize = 64;

/// Validate an assembler override name: trimmed, printable ASCII, at most
/// [`ASSEMBLER_OVERRIDE_MAX_LEN`] bytes. Empty returns `None` (auto-detect).
pub fn validate_assembler_override(value: &str) -> Option<String> {
    let name = value.trim();
    if name.is_empty()
        || name.len() > ASSEMBLER_OVERRIDE_MAX_LEN
        || !name.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return None;
    }
    Some(name.to_string())
}

pub fn path_from_env_vars(get: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    if let Some(value) = get("DC_SETTINGS").filter(|v| !v.is_empty()) {
        return PathBuf::from(value);
    }
    if let Some(value) = get("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(value).join("decompilation-craft/settings.txt");
    }
    if let Some(value) = get("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(value).join(".config/decompilation-craft/settings.txt");
    }
    PathBuf::from("./.decompilation-craft-settings.txt")
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}
