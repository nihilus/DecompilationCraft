//! User-facing decompiler options, shaped after Ghidra's
//! `DecompileOptions` (`Analysis.*` / `Display.*` tool options in
//! `Ghidra/Features/Decompiler/.../DecompileOptions.java`): the subset
//! with an honest equivalent in this architecture, defaults matching
//! the behaviour before these options existed.
//!
//! Persistence lives in `crate::settings` (the hand-rolled text
//! format, `deopt_<key>` lines); the GUI Options menu and the CLI
//! `--decompiler-option key=value` flag both edit this struct, via
//! [`DecompilerOptions::apply_key_value`].
//!
//! Threading: the backend trait signatures (`decompile(db, func)`)
//! are used at 60+ call sites, so options are not threaded through
//! them. Instead the current options live in a thread-local set by
//! the entry points (GUI settings scope, CLI process default) and
//! read at the consumption points in `pattern.rs`, `passes.rs` and
//! `mod.rs`. [`scoped`] is the RAII guard for "run this decompile
//! with these options": it restores the previous value on drop.

use std::cell::Cell;

/// How integer literals print (Ghidra `Display.Integer format`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegerFormat {
    /// Today's threshold: small magnitudes decimal, larger hex.
    BestFit,
    /// Hex for magnitudes above 9, decimal for 0..=9.
    Hex,
    /// Every integer literal in decimal.
    Decimal,
}

impl IntegerFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            IntegerFormat::BestFit => "best",
            IntegerFormat::Hex => "hex",
            IntegerFormat::Decimal => "dec",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "best" | "bestfit" | "best-fit" => Some(IntegerFormat::BestFit),
            "hex" | "hexadecimal" => Some(IntegerFormat::Hex),
            "dec" | "decimal" => Some(IntegerFormat::Decimal),
            _ => None,
        }
    }
}

/// Where a lone `{` line attaches (Ghidra `Display.Brace format for *`
/// collapsed to one choice; today function/if braces are own-line and
/// loop/switch headers already carry theirs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BraceStyle {
    /// `{` stays on its own line (today's behaviour).
    OwnLine,
    /// A lone `{` line merges onto the previous line (`if (c) {`).
    SameLine,
}

impl BraceStyle {
    pub fn as_str(self) -> &'static str {
        match self {
            BraceStyle::OwnLine => "own",
            BraceStyle::SameLine => "same",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "own" | "ownline" | "own-line" | "next" => Some(BraceStyle::OwnLine),
            "same" | "sameline" | "same-line" => Some(BraceStyle::SameLine),
            _ => None,
        }
    }
}

/// Trailing-comment style (Ghidra `Display.Comment style`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommentStyle {
    /// `//` comments (today's Hex-Rays shape).
    Cpp,
    /// `/* */` comments (Ghidra's C style).
    C,
}

impl CommentStyle {
    pub fn as_str(self) -> &'static str {
        match self {
            CommentStyle::Cpp => "cpp",
            CommentStyle::C => "c",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "cpp" | "c++" => Some(CommentStyle::Cpp),
            "c" => Some(CommentStyle::C),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecompilerOptions {
    /// Lifter step budget per function, in instructions processed
    /// (Ghidra: Max Instructions per Function, suggested 100000).
    /// `0` = no budget (today). Exceeding it truncates the body.
    pub max_instructions_per_function: usize,
    /// Recover validated jump tables into `switch` (today: on).
    pub jumptable_recovery: bool,
    /// Run the IR const-fold/copy-prop/expr-prop/simplify/dead-assign
    /// pipeline to a fixpoint (today: on).
    pub simplify_passes: bool,
    /// Textual loop structuring + originality folds in
    /// `canonical_lines` (today: on).
    pub goto_folds: bool,
    /// Substitute DWARF macro constants for literals (today: on).
    pub dwarf_macro_names: bool,
    /// Legacy broad seeding from `Function.debug_locals` locations
    /// (today: off). Exact DWARF formal parameters and locals in
    /// `Database::dwarf_frame` are always applied, matched by ABI
    /// register / resolved frame-base offset; this option only adds
    /// the older `debug_locals` hints (e.g. STABS/PDB or hand-built
    /// fixtures) on top.
    pub dwarf_locals_as_params: bool,
    /// Append `// file:line` (from `Database::line_info`) to
    /// pseudocode lines. Today pseudocode carries none (the listing
    /// annotator still shows them there), so the default is off.
    pub file_line_comments: bool,
    /// Spaces per indent level when rendering (Ghidra default 2 is
    /// also today's `PseudoLine::plain` unit). Accepted range 1..=16.
    pub indent_width: usize,
    /// Drop instructions after a return/goto up to the next label
    /// (Ghidra `Analysis.Eliminate unreachable code`; today: on).
    pub eliminate_unreachable_code: bool,
    pub integer_format: IntegerFormat,
    pub brace_style: BraceStyle,
    pub comment_style: CommentStyle,
    /// Option cap on jump-table entries (Ghidra: Max Entries per
    /// Jumptable). `0` = no option cap; the resolver's internal
    /// sanity bound still applies either way.
    pub max_jump_table_entries: usize,
}

impl Default for DecompilerOptions {
    fn default() -> Self {
        Self::defaults()
    }
}

impl DecompilerOptions {
    pub fn defaults() -> Self {
        Self {
            max_instructions_per_function: 0,
            jumptable_recovery: true,
            simplify_passes: true,
            goto_folds: true,
            dwarf_macro_names: true,
            dwarf_locals_as_params: false,
            file_line_comments: false,
            indent_width: 2,
            eliminate_unreachable_code: true,
            integer_format: IntegerFormat::BestFit,
            brace_style: BraceStyle::OwnLine,
            comment_style: CommentStyle::Cpp,
            max_jump_table_entries: 0,
        }
    }

    /// Canonical key names accepted by [`apply_key_value`](Self::apply_key_value)
    /// (the CLI `--decompiler-option` keys; settings lines prefix them
    /// with `deopt_`).
    pub const KEYS: &[&'static str] = &[
        "max_instructions_per_function",
        "jumptable_recovery",
        "simplify_passes",
        "goto_folds",
        "dwarf_macro_names",
        "dwarf_locals_as_params",
        "file_line_comments",
        "indent_width",
        "eliminate_unreachable_code",
        "integer_format",
        "brace_style",
        "comment_style",
        "max_jump_table_entries",
    ];

    /// Apply one `key=value` pair. Unknown keys and malformed values
    /// are `Err` and leave the struct unchanged (value validated
    /// before assignment), so settings loading can fall back to the
    /// previous/default value per field.
    pub fn apply_key_value(&mut self, key: &str, value: &str) -> Result<(), String> {
        let key = key.trim();
        let value = value.trim();
        let bad = |what: &str| format!("invalid value '{value}' for {key} ({what})");
        match key {
            "max_instructions_per_function" => {
                let n: usize = value.parse().map_err(|_| bad("usize, 0 = unlimited"))?;
                self.max_instructions_per_function = n;
            }
            "jumptable_recovery" => {
                self.jumptable_recovery = parse_bool(value).ok_or_else(|| bad("bool"))?
            }
            "simplify_passes" => {
                self.simplify_passes = parse_bool(value).ok_or_else(|| bad("bool"))?
            }
            "goto_folds" => self.goto_folds = parse_bool(value).ok_or_else(|| bad("bool"))?,
            "dwarf_macro_names" => {
                self.dwarf_macro_names = parse_bool(value).ok_or_else(|| bad("bool"))?
            }
            "dwarf_locals_as_params" => {
                self.dwarf_locals_as_params = parse_bool(value).ok_or_else(|| bad("bool"))?
            }
            "file_line_comments" => {
                self.file_line_comments = parse_bool(value).ok_or_else(|| bad("bool"))?
            }
            "indent_width" => {
                let n: usize = value.parse().map_err(|_| bad("usize 1..=16"))?;
                if !(1..=16).contains(&n) {
                    return Err(bad("usize 1..=16"));
                }
                self.indent_width = n;
            }
            "eliminate_unreachable_code" => {
                self.eliminate_unreachable_code = parse_bool(value).ok_or_else(|| bad("bool"))?
            }
            "integer_format" => {
                self.integer_format =
                    IntegerFormat::parse(value).ok_or_else(|| bad("best|hex|dec"))?
            }
            "brace_style" => {
                self.brace_style = BraceStyle::parse(value).ok_or_else(|| bad("own|same"))?
            }
            "comment_style" => {
                self.comment_style = CommentStyle::parse(value).ok_or_else(|| bad("cpp|c"))?
            }
            "max_jump_table_entries" => {
                let n: usize = value.parse().map_err(|_| bad("usize, 0 = no option cap"))?;
                self.max_jump_table_entries = n;
            }
            _ => {
                return Err(format!(
                    "unknown decompiler option '{key}' (known: {})",
                    Self::KEYS.join(", ")
                ));
            }
        }
        Ok(())
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

thread_local! {
    // Non-const initializer (evaluated lazily per thread): the one
    // definition of the defaults stays in `defaults()` above, and
    // per-thread storage keeps parallel test threads isolated.
    static CURRENT: Cell<DecompilerOptions> = Cell::new(DecompilerOptions::defaults());
}

/// The options in effect on this thread (defaults when unset).
pub fn current() -> DecompilerOptions {
    CURRENT.with(|c| c.get())
}

/// Spaces per indent level for `PseudoLine::plain()` rendering.
pub fn indent_width() -> usize {
    current().indent_width
}

/// Set the process/thread-wide current options (CLI entry points).
pub fn set_current(options: DecompilerOptions) {
    CURRENT.with(|c| c.set(options));
}

/// RAII guard from [`scoped`]: restores the previous options on drop.
pub struct ScopedOptions {
    previous: DecompilerOptions,
}

/// Run the enclosing scope with `options` current; the previous
/// value is restored when the returned guard drops.
pub fn scoped(options: DecompilerOptions) -> ScopedOptions {
    let previous = current();
    set_current(options);
    ScopedOptions { previous }
}

impl Drop for ScopedOptions {
    fn drop(&mut self) {
        set_current(self.previous);
    }
}
