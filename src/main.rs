//! DecompilationCraft entry point: GUI by default, plus headless
//! `--dump-pseudocode`, `--dump-config`, `--load-plugin`, `--debug-run`,
//! SigServer server/DB modes and MCP stdio (`--mcp`) modes.

use decompilation_craft::app::{DecompApp, parse_hex};
use decompilation_craft::desktop;
use decompilation_craft::formats;
use decompilation_craft::model::Database;
use decompilation_craft::plugins::{PluginContext, PluginHost};
use eframe::egui;
use std::io::Read;
use std::path::PathBuf;

const USAGE: &str = "\
DecompilationCraft - IDA Pro + Ghidra style decompiler/debugger look-alike

USAGE:
  decompilation-craft [FILE]                  GUI (demo database when no FILE)
  decompilation-craft --dump-pseudocode FILE [--backend ID] [--att] [--ssa] [--ir]
                        [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]
  decompilation-craft --dump-config FILE
  decompilation-craft --list-functions FILE [--file FILE]
  decompilation-craft --disasm FILE [--addr 0xADDR] [--count N] [--file FILE]
  decompilation-craft --export-decompiled FILE [--out OUT.ext] [--export-dir DIR]
                        [--export-json OUT.json] [--backend ID]
                        [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]
  decompilation-craft --export-pdf FILE [--out OUT.pdf] [--backend ID]
                        [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]
  decompilation-craft --print-decompiled FILE [--backend ID]
                        [--libmatch SIGLIST] [--pdb FILE] [--plugin FILE.so]
  decompilation-craft --load-plugin FILE.so [--file DB] [--plugin-dir DIR]...
  --plugin-dir DIR (repeatable; also on --dump-pseudocode, --export-decompiled,
                        --export-pdf and --print-decompiled) load *.dcplugin manifests
                        from DIR before --plugin. The GUI instead auto-loads
                        $DC_PLUGIN_PATH, ./plugins and <exe-dir>/plugins at startup.
  --header FILE    (repeatable; headless dump modes) load a header/source file
                        after the binary, dispatched by extension (.h/.hh/.hpp/
                        .hxx/.c/.cpp/.cc/.cxx, .cs, .pas/.pp/.inc, .ads/.ada,
                        .go, .rs): its types, prototypes and constants are
                        applied before decompilation. A file that fails to
                        parse warns and the dump continues; an unknown
                        extension exits 2 listing the supported ones.
  decompilation-craft --list-plugins [DIR]      list *.dcplugin manifests in DIR (default \".\")
  decompilation-craft --idc SCRIPT.idc [--file DB]
                        [--save-project OUT.dcproj] run an IDC script against
                        DB, or the demo database when --file is omitted
  decompilation-craft --python SCRIPT.py [--file DB]
                        [--save-project OUT.dcproj] [--python-dir DIR]
                        [-- ARGS...] run a Python script against IDA's
                        Python API (idaapi/idautils/idc/ida_* shims in
                        python/); see docs/PYTHON_API.md
  decompilation-craft --debug-run FILE [--breakpoint main|0xADDR]...
  decompilation-craft --debug-gdb HOST:PORT [--arch x86_64|aarch64]
                        [--breakpoint 0xADDR]...
  decompilation-craft --mcp       MCP (Model Context Protocol) server over
                        stdio: JSON-RPC 2.0, one message per line on
                        stdin/stdout, logs to stderr. Load a file with
                        the dc_load tool. See docs/MCP.md.
  decompilation-craft --sigserver-serve [BIND] [--sigserver-bind ADDR]
                        [--sigserver-db DIR] [--sigserver-token TOKEN]
                        [--sigserver-cert PEM --sigserver-key PEM]
                        SigServer: multi-user/team signature server
                        (headless; IPv4/IPv6, default 127.0.0.1:8765).
                        --sigserver-cert/--sigserver-key enable rustls TLS.
                        See docs/SIGSERVER.md.
  decompilation-craft --sigserver-add KEY NAME [SIG] [--sigserver-db DIR]
                        [--sigserver-team TEAM] [--sigserver-user USER]
                        [--sigserver-personal] [--sigserver-metadata META]
                        register a signature in the local DB; KEY is text
                        or 0x-prefixed hex bytes hashed with SHA-256.
  decompilation-craft --help
  --decompiler-option KEY=VALUE (repeatable; headless modes)
                        set a decompiler option for this run:
                        max_instructions_per_function, jumptable_recovery,
                        simplify_passes, goto_folds, dwarf_macro_names,
                        dwarf_locals_as_params, file_line_comments,
                        indent_width, eliminate_unreachable_code,
                        integer_format (best|hex|dec), brace_style (own|same),
                        comment_style (cpp|c), max_jump_table_entries.
                        In the GUI use Options > Decompiler options.
  --assembler NAME (repeatable; headless dump/export modes)
                        override the detected assembler label (recognized
                        presets: \"GNU AS\", \"LLVM / Clang 'as'\", \"MASM\",
                        \"NASM\", \"FASM\", \"TASM\"; any printable ASCII name
                        <= 64 chars is allowed). \"auto\" clears the override
                        to show auto-detection. Precedence: --assembler >
                        Settings override > loader detection. In the GUI
                        use Options > Assembler override...

Backends: hexrays (default), ghidra, cpp, java, kotlin, scala, csharp, vb6, rust, swift, objc, dart, go, pascal (delphi), ada, javascript, fortran, cobol
Formats: ELF, PE/DLL, Mach-O, COFF/ECOFF/XCOFF, a.out/b.out, NE, LX/LE,
      VxD, Turbo Pascal EXE/TPU, COM, .NET (CLR), Java class/jar, Dalvik DEX, VB6,
      UPX-packed, IDA/Ghidra databases, ar archives, iHex/S-record/TekHex,
      Amiga/GB/iNES, bitcode, raw
ISAs: 105 registered processors with real subset decoders (x86-64/i386,
      AArch64/AArch32, ARM/Thumb, RISC-V, MIPS, PowerPC, SuperH, AVR8,
      MC68000, PDP-11, JVM, CIL, VB p-code, and more).
FILE may be `-` to read stdin (dump/debug/export modes need a real path).

Headless loads accept forcing flags after FILE (GUI and .dcproj
projects ignore them):
  --isa ID       force ISA registry id (e.g. x86_64, aarch64, rv64):
                 re-sweeps every function with that decoder before
                 annotation/discovery/decompilation
  --format ID    force format registry id (e.g. elf, pe, macho, raw,
                 com): tries that loader directly, skipping detection
";

#[cfg_attr(windows, windows_subsystem = "windows")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return;
    }
    let decompiler_options = match parse_decompiler_options(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    decompilation_craft::decompilers::options::set_current(decompiler_options);
    if args.iter().any(|a| a == "--mcp") {
        std::process::exit(run_mcp());
    }
    if args.iter().any(|a| a == "--sigserver-serve") {
        std::process::exit(run_sigserver_serve(&args));
    }
    if args.iter().any(|a| a == "--sigserver-add") {
        std::process::exit(run_sigserver_add(&args));
    }
    let overrides = match parse_overrides(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let _ = OVERRIDES.set(overrides);
    let parsed_plugin_dirs = match parse_plugin_dirs(&args) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let _ = PLUGIN_DIRS.set(parsed_plugin_dirs);
    let parsed_header_files = match parse_header_files(&args) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let _ = HEADER_FILES.set(parsed_header_files);
    let assembler_override = match parse_assembler_arg(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let _ = ASSEMBLER_ARG.set(assembler_override);
    if let Some(pos) = args.iter().position(|a| a == "--dump-pseudocode") {
        std::process::exit(run_dump(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--dump-config") {
        std::process::exit(run_dump_config(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--list-functions") {
        std::process::exit(run_list_functions(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--disasm") {
        std::process::exit(run_disasm(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--export-decompiled") {
        std::process::exit(run_export_decompiled(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--export-pdf") {
        std::process::exit(run_export_pdf(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--print-decompiled") {
        std::process::exit(run_print_decompiled(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--load-plugin") {
        std::process::exit(run_load_plugin(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--list-plugins") {
        std::process::exit(run_list_plugins(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--idc") {
        std::process::exit(run_idc(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--python") {
        std::process::exit(run_python(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--debug-run") {
        std::process::exit(run_debug(&args, pos));
    }
    if let Some(pos) = args.iter().position(|a| a == "--debug-gdb") {
        std::process::exit(run_debug_gdb(&args, pos));
    }
    if !plugin_dirs().is_empty() {
        eprintln!(
            "--plugin-dir needs a headless mode (GUI auto-loads default plugin directories)\n{USAGE}"
        );
        std::process::exit(2);
    }
    if !header_files().is_empty() {
        eprintln!(
            "--header needs a headless mode (use File > Load Header File... in the GUI)\n{USAGE}"
        );
        std::process::exit(2);
    }
    if args.iter().any(|a| a == "--decompiler-option") {
        eprintln!(
            "--decompiler-option needs a headless mode (use Options > Decompiler options in the GUI)\n{USAGE}"
        );
        std::process::exit(2);
    }
    if assembler_arg().is_some() {
        eprintln!(
            "--assembler needs a headless mode (use Options > Assembler override... in the GUI)\n{USAGE}"
        );
        std::process::exit(2);
    }
    let file = args.iter().find(|a| !a.starts_with('-')).cloned();
    run_gui(file);
}

fn opt_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

/// `--libmatch FILE`, with `--flirt FILE` kept as a deprecated alias.
fn libmatch_path(args: &[String]) -> Option<String> {
    opt_value(args, "--libmatch").or_else(|| opt_value(args, "--flirt"))
}

/// Positional arguments following `flag`, stopping at the next flag.
fn positional_args_after(args: &[String], flag: &str) -> Vec<String> {
    match args.iter().position(|a| a == flag) {
        Some(pos) => args[pos + 1..]
            .iter()
            .take_while(|a| !a.starts_with("--"))
            .cloned()
            .collect(),
        None => Vec::new(),
    }
}

fn run_sigserver_serve(args: &[String]) -> i32 {
    use decompilation_craft::signatures::sigserver::{
        DEFAULT_BIND, DEFAULT_DB_DIR, ServerOptions, SigServer,
    };
    let bind = positional_args_after(args, "--sigserver-serve")
        .first()
        .cloned()
        .or_else(|| opt_value(args, "--sigserver-bind"))
        .unwrap_or_else(|| DEFAULT_BIND.to_string());
    let db_dir = opt_value(args, "--sigserver-db").unwrap_or_else(|| DEFAULT_DB_DIR.to_string());
    let token = opt_value(args, "--sigserver-token")
        .or_else(|| std::env::var("DECOMPILATIONCRAFT_SIGSERVER_TOKEN").ok())
        .filter(|v| !v.is_empty());
    let options = ServerOptions {
        bind,
        db_dir: db_dir.into(),
        token,
        cert: opt_value(args, "--sigserver-cert").map(Into::into),
        key: opt_value(args, "--sigserver-key").map(Into::into),
        ..ServerOptions::default()
    };
    let server = match SigServer::new(options) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("--sigserver-serve: {e}");
            return 3;
        }
    };
    let bound = match server.bind() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("--sigserver-serve: {e}");
            return 3;
        }
    };
    let addrs: Vec<String> = bound.addrs().iter().map(ToString::to_string).collect();
    eprintln!(
        "[SigServer] serving {} from {}",
        addrs.join(", "),
        server.store().dir().display()
    );
    if let Some(dual) = bound.dual_stack_ipv4() {
        eprintln!("[SigServer] [::] dual-stack IPv4: {dual}");
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn run_sigserver_add(args: &[String]) -> i32 {
    use decompilation_craft::signatures::sigserver::{
        DEFAULT_DB_DIR, Scope, SignatureStore, register_from_key,
    };
    let pos = positional_args_after(args, "--sigserver-add");
    let (key, name, signature) = match pos.as_slice() {
        [key, name] => (key.as_str(), name.as_str(), ""),
        [key, name, sig] => (key.as_str(), name.as_str(), sig.as_str()),
        _ => {
            eprintln!("--sigserver-add needs KEY NAME [SIG]\n{USAGE}");
            return 2;
        }
    };
    let team = opt_value(args, "--sigserver-team").unwrap_or_else(|| "public".to_string());
    let user = opt_value(args, "--sigserver-user").unwrap_or_else(|| "anonymous".to_string());
    let scope = if args.iter().any(|a| a == "--sigserver-personal") {
        Scope::User
    } else {
        Scope::Team
    };
    let db_dir = opt_value(args, "--sigserver-db").unwrap_or_else(|| DEFAULT_DB_DIR.to_string());
    let metadata = opt_value(args, "--sigserver-metadata").unwrap_or_default();
    let store = match SignatureStore::open(&db_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("--sigserver-add: {e}");
            return 3;
        }
    };
    match register_from_key(&store, key, &team, &user, scope, name, signature, &metadata) {
        Ok(()) => {
            println!("[SigServer] registered {name} in {team} ({scope:?})");
            0
        }
        Err(e) => {
            eprintln!("--sigserver-add: {e}");
            3
        }
    }
}

/// `--isa`/`--format` forcing, parsed once in `main` and read by the
/// load helpers below (the GUI loader in `app::open_path` does not
/// see it, and project files ignore it with a load message).
#[derive(Default)]
struct LoadOverrides {
    isa: Option<String>,
    format: Option<String>,
}

static OVERRIDES: std::sync::OnceLock<LoadOverrides> = std::sync::OnceLock::new();

fn overrides() -> &'static LoadOverrides {
    OVERRIDES.get_or_init(LoadOverrides::default)
}

/// `--plugin-dir DIR` (repeatable), parsed once in `main` and applied
/// to each headless `PluginHost` before `--plugin` loading. The GUI
/// does not read this; it auto-loads the default directories instead.
static PLUGIN_DIRS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

fn plugin_dirs() -> &'static [String] {
    PLUGIN_DIRS.get_or_init(Vec::new)
}

fn parse_plugin_dirs(args: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if a == "--plugin-dir" {
            match args.get(i + 1).filter(|v| !v.starts_with("--")) {
                Some(v) => out.push(v.clone()),
                None => return Err("--plugin-dir needs a value".to_string()),
            }
        }
    }
    Ok(out)
}

/// `--decompiler-option KEY=VALUE` (repeatable), parsed once in
/// `main` and installed as the process-wide current options
/// (`decompilers::options::set_current`): every headless mode here
/// decompiles on the main thread, and the GUI is rejected above
/// (its Options menu edits the persisted copy instead).
fn parse_decompiler_options(
    args: &[String],
) -> Result<decompilation_craft::decompilers::options::DecompilerOptions, String> {
    use decompilation_craft::decompilers::options::DecompilerOptions;
    let mut out = DecompilerOptions::defaults();
    for (i, a) in args.iter().enumerate() {
        if a == "--decompiler-option" {
            let Some(pair) = args.get(i + 1).filter(|v| !v.starts_with("--")) else {
                return Err("--decompiler-option needs KEY=VALUE".to_string());
            };
            let Some((key, value)) = pair.split_once('=') else {
                return Err(format!(
                    "--decompiler-option {pair} needs KEY=VALUE (known: {})",
                    DecompilerOptions::KEYS.join(", ")
                ));
            };
            out.apply_key_value(key, value)
                .map_err(|e| format!("--decompiler-option {pair}: {e}"))?;
        }
    }
    Ok(out)
}

fn apply_plugin_dirs(host: &mut PluginHost) -> Vec<String> {
    let mut msgs = Vec::new();
    for dir in plugin_dirs() {
        msgs.extend(decompilation_craft::plugins::load_manifest_dir(
            host,
            std::path::Path::new(dir),
        ));
    }
    msgs
}

/// `--header FILE` (repeatable), parsed once in `main` like
/// `--plugin-dir` and applied to every headless load (see
/// `load_database_with_state`) after the binary's own symbols, before
/// the dump modes decompile. The GUI does not read this; it has its
/// own File > Load Header File... entry instead.
static HEADER_FILES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

const HEADER_EXTENSIONS: &str = ".h, .hh, .hpp, .hxx, .c, .cpp, .cc, .cxx, .cs, .pas, .pp, .inc, .lpr, .lfm, .ads, .ada, .go, .rs";

fn header_files() -> &'static [String] {
    HEADER_FILES.get_or_init(Vec::new)
}

fn header_extension_supported(path: &str) -> bool {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some(
            "h" | "hh"
                | "hpp"
                | "hxx"
                | "c"
                | "cpp"
                | "cc"
                | "cxx"
                | "cs"
                | "pas"
                | "pp"
                | "inc"
                | "lpr"
                | "lfm"
                | "ads"
                | "ada"
                | "go"
                | "rs"
        )
    )
}

fn parse_header_files(args: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if a == "--header" {
            match args.get(i + 1).filter(|v| !v.starts_with("--")) {
                Some(v) if header_extension_supported(v) => out.push(v.clone()),
                Some(v) => {
                    return Err(format!(
                        "--header {v}: unsupported extension (supported: {HEADER_EXTENSIONS})"
                    ));
                }
                None => return Err("--header needs a value".to_string()),
            }
        }
    }
    Ok(out)
}

/// Apply one header file to `db`, dispatched by extension. Returns the
/// parser's log lines; on error `db` is untouched by that parser.
fn apply_header_file(db: &mut Database, path: &std::path::Path) -> Result<Vec<String>, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "h" | "hh" | "hpp" | "hxx" | "c" | "cpp" | "cc" | "cxx" => {
            decompilation_craft::symbols::cheader::apply_cheader(db, path)
        }
        "cs" => decompilation_craft::symbols::csheader::apply_cs_header(db, path),
        "pas" | "pp" | "inc" | "lpr" => {
            decompilation_craft::symbols::pascalheader::apply_pascal_header(db, path)
        }
        "lfm" => decompilation_craft::rtti_fpc::apply_lfm_header(db, path),
        "ads" | "ada" => decompilation_craft::symbols::adaheader::apply_ada_header(db, path),
        "go" => decompilation_craft::symbols::goheader::apply_go_header(db, path),
        "rs" => decompilation_craft::symbols::rustheader::apply_rust_header(db, path),
        _ => Err(format!(
            "unsupported extension '.{ext}' (supported: {HEADER_EXTENSIONS})"
        )),
    }
}

/// Apply every `--header` file in order. The parsers push most of
/// their lines into `db.load_messages` themselves; the returned lines
/// are merged in deduped (so each parser's summary line lands there
/// exactly once). A file that fails to parse warns on stderr and the
/// load/dump continues without it (unlike `--pdb`, whose failure is
/// fatal): the binary still decompiles.
fn apply_header_files(db: &mut Database) {
    for file in header_files() {
        match apply_header_file(db, std::path::Path::new(file)) {
            Ok(msgs) => {
                for m in msgs {
                    if !db.load_messages.contains(&m) {
                        db.load_messages.push(m);
                    }
                }
            }
            Err(e) => eprintln!("--header {file}: {e} (continuing without it)"),
        }
    }
}

/// `--assembler NAME` (repeatable, last wins; `auto` clears), parsed once
/// in `main` and applied in `load_database_with_state` after loading:
/// CLI `--assembler` > persisted Settings override > loader detection.
/// Outer `None` means the flag was not given; inner `None` means `auto`.
static ASSEMBLER_ARG: std::sync::OnceLock<Option<Option<String>>> = std::sync::OnceLock::new();

fn assembler_arg() -> Option<&'static Option<String>> {
    ASSEMBLER_ARG.get().and_then(|v| v.as_ref())
}

fn parse_assembler_arg(args: &[String]) -> Result<Option<Option<String>>, String> {
    use decompilation_craft::settings::{ASSEMBLER_OVERRIDE_MAX_LEN, validate_assembler_override};
    let mut result: Option<Option<String>> = None;
    for (i, a) in args.iter().enumerate() {
        if a == "--assembler" {
            let Some(value) = args.get(i + 1).filter(|v| !v.starts_with("--")) else {
                return Err("--assembler needs a value (NAME or auto)".to_string());
            };
            result = if value.eq_ignore_ascii_case("auto") {
                Some(None)
            } else {
                let Some(name) = validate_assembler_override(value) else {
                    return Err(format!(
                        "--assembler {value:?} must be printable ASCII of at most {ASSEMBLER_OVERRIDE_MAX_LEN} chars"
                    ));
                };
                Some(Some(name))
            };
        }
    }
    Ok(result)
}

fn apply_assembler_precedence(db: &mut Database) {
    let settings = decompilation_craft::settings::Settings::load(
        &decompilation_craft::settings::Settings::path_from_env(),
    );
    let detected = db.assembler.clone();
    settings.apply_assembler_override(db);
    if let Some(cli) = assembler_arg() {
        db.assembler = cli.clone().or(detected);
    }
}

fn parse_overrides(args: &[String]) -> Result<LoadOverrides, String> {
    let mut out = LoadOverrides::default();
    for flag in ["--isa", "--format"] {
        if !args.iter().any(|a| a == flag) {
            continue;
        }
        let Some(value) = opt_value(args, flag).filter(|v| !v.starts_with("--")) else {
            return Err(format!("{flag} needs a value"));
        };
        match flag {
            "--isa" => out.isa = Some(value),
            _ => out.format = Some(value),
        }
    }
    if let Some(isa) = &out.isa
        && decompilation_craft::isa::by_id(isa).is_none()
    {
        return Err(format!(
            "unknown --isa id '{isa}' (known: {})",
            decompilation_craft::isa::names()
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(format) = &out.format {
        let known = formats::format_ids();
        if !known.iter().any(|id| id.eq_ignore_ascii_case(format)) {
            return Err(format!(
                "unknown --format id '{format}' (known: {})",
                known.join(", ")
            ));
        }
    }
    Ok(out)
}

fn note_project_override(db: &mut Database) {
    if overrides().isa.is_some() || overrides().format.is_some() {
        db.load_messages
            .push("[override] --isa/--format ignored for project files".to_string());
    }
}

fn load_database(path: &str) -> Result<Database, String> {
    load_database_with_state(path).map(|(db, _)| db)
}

fn load_database_with_state(
    path: &str,
) -> Result<(Database, Option<decompilation_craft::project::ProjectState>), String> {
    if path == "-" {
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.starts_with(b"DCPROJ ") {
            let text = String::from_utf8(bytes).map_err(|e| format!("project: {e}"))?;
            let (mut db, state) = decompilation_craft::project::load(&text)?;
            note_project_override(&mut db);
            apply_header_files(&mut db);
            apply_assembler_precedence(&mut db);
            return Ok((db, Some(state)));
        }
        return formats::load_with(
            &bytes,
            None,
            overrides().isa.as_deref(),
            overrides().format.as_deref(),
        )
        .map(|mut db| {
            apply_header_files(&mut db);
            apply_assembler_precedence(&mut db);
            (db, None)
        });
    }
    if std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        == Some("dcproj")
    {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let (mut db, state) = decompilation_craft::project::load(&text)?;
        note_project_override(&mut db);
        apply_header_files(&mut db);
        return Ok((db, Some(state)));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    formats::load_with(
        &bytes,
        Some(PathBuf::from(path)),
        overrides().isa.as_deref(),
        overrides().format.as_deref(),
    )
    .map(|mut db| {
        apply_header_files(&mut db);
        apply_assembler_precedence(&mut db);
        (db, None)
    })
}

/// Load a plugin by kind: PE DLLs go through the Wine shim, others native.
pub fn load_plugin_dispatch(
    host: &mut PluginHost,
    path: &std::path::Path,
) -> Result<String, String> {
    let is_pe = std::fs::read(path)
        .map(|b| {
            b.len() >= 0x40 && &b[0..2] == b"MZ" && {
                let off = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
                b.get(off..off + 4) == Some(b"PE\0\0")
            }
        })
        .unwrap_or(false);
    if is_pe {
        host.load_wine(path)
    } else {
        host.load_native(path)
    }
}

/// Render pre-SSA IR as display lines, mirroring `ssa::format_ssa`.
fn format_ir(ir: &decompilation_craft::ir::IrFunction) -> Vec<String> {
    use decompilation_craft::ir::IrStmt;
    let mut out = Vec::new();
    out.push(format!("ir {} @ {:#x}", ir.name, ir.addr));
    for block in &ir.blocks {
        if !block.name.is_empty() {
            match block.addr {
                Some(addr) => out.push(format!("{}: ; {:#x}", block.name, addr)),
                None => out.push(format!("{}:", block.name)),
            }
        }
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Label(l) => out.push(format!("{l}:")),
                IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                    out.push(format!("  {} = {};", dst.text(), src.text()));
                }
                IrStmt::Phi { dst, args } => {
                    let args = args.iter().map(|a| a.text()).collect::<Vec<_>>().join(", ");
                    out.push(format!("  {} = phi({});", dst.text(), args));
                }
                IrStmt::Call { target, args, ret } => {
                    let args = args.iter().map(|a| a.text()).collect::<Vec<_>>().join(", ");
                    let call = format!("{}({})", target.text(), args);
                    match ret {
                        Some(r) => out.push(format!("  {} = {call};", r.text())),
                        None => out.push(format!("  {call};")),
                    }
                }
                IrStmt::Branch {
                    cond: Some(c),
                    target,
                } => out.push(format!("  if ({c}) goto {target};")),
                IrStmt::Branch { cond: None, target } => {
                    out.push(format!("  goto {target};"));
                }
                IrStmt::Return(Some(v)) => out.push(format!("  return {};", v.text())),
                IrStmt::Return(None) => out.push("  return;".to_string()),
                IrStmt::Switch { scrutinee, .. } => {
                    out.push(format!("  switch ({scrutinee}) {{ /* jump table */ }}"))
                }
                IrStmt::Nop => {}
                IrStmt::Raw(s) => out.push(format!("  {s}")),
            }
        }
    }
    if out.len() == 1 {
        out.push("  ; (no statements)".to_string());
    }
    out
}

fn run_dump(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1) else {
        eprintln!("--dump-pseudocode needs a FILE\n{USAGE}");
        return 2;
    };
    let backend_arg = opt_value(args, "--backend");
    let att =
        args.iter().any(|a| a == "--att") || opt_value(args, "--syntax").as_deref() == Some("att");
    let dump_ssa = args.iter().any(|a| a == "--ssa");
    let dump_ir = args.iter().any(|a| a == "--ir");
    let (mut db, project_state) = match load_database_with_state(path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let backend = backend_arg.unwrap_or_else(|| {
        project_state
            .as_ref()
            .map(|s| s.backend.clone())
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "hexrays".to_string())
    });
    let mut host = PluginHost::new();
    for m in apply_plugin_dirs(&mut host) {
        eprintln!("{m}");
    }
    if let Some(plugin) = opt_value(args, "--plugin") {
        match load_plugin_dispatch(&mut host, std::path::Path::new(&plugin)) {
            Ok(name) => eprintln!("[Plugin] loaded {name}"),
            Err(e) => {
                eprintln!("[Plugin] load failed: {e}");
                return 3;
            }
        }
    }
    if let Some(libmatch_path) = libmatch_path(args) {
        match std::fs::read_to_string(&libmatch_path) {
            Ok(text) => match decompilation_craft::signatures::libmatch::parse_db(&text) {
                Ok(sigs) => {
                    let msgs = decompilation_craft::signatures::libmatch::apply(&mut db, &sigs);
                    for m in msgs {
                        eprintln!("{m}");
                    }
                }
                Err(e) => {
                    eprintln!("--libmatch: {e}");
                    return 3;
                }
            },
            Err(e) => {
                eprintln!("--libmatch: {e}");
                return 3;
            }
        }
    }
    if let Some(pdb_path) = opt_value(args, "--pdb") {
        match decompilation_craft::symbols::apply_pdb_file(&mut db, std::path::Path::new(&pdb_path))
        {
            Ok(msgs) => {
                for m in msgs {
                    eprintln!("{m}");
                }
            }
            Err(e) => {
                eprintln!("--pdb: {e}");
                return 3;
            }
        }
    }
    let ctx = PluginContext::from_db(&db);
    for m in host.init_all(&ctx) {
        eprintln!("{m}");
    }
    let msgs = decompilation_craft::plugins::redecompile_with_plugins(&host, &mut db, &backend);
    for m in msgs {
        eprintln!("{m}");
    }
    for m in &db.load_messages {
        eprintln!("{m}");
    }
    println!(
        "; {} ({}, {}) backend={}",
        db.title, db.format, db.arch, backend
    );
    for f in &db.functions {
        println!("=== {} @ {:X} ===", f.name, f.addr);
        if dump_ssa {
            let ssa = decompilation_craft::decompilers::ssa::lift_to_ssa(f);
            for line in decompilation_craft::decompilers::ssa::format_ssa(&ssa) {
                println!("{}", line);
            }
        } else if dump_ir {
            let ir = decompilation_craft::decompilers::decompile_ir(&db, f);
            for line in format_ir(&ir) {
                println!("{line}");
            }
        } else {
            for line in &f.pseudo {
                println!("{}", line.plain());
            }
        }
        println!("; listing");
        for ins in &f.instructions {
            let c = ins
                .comment
                .as_deref()
                .map(|c| format!("  {c}"))
                .unwrap_or_default();
            println!(
                "  {:08X}  {:<47} {}{}",
                ins.addr,
                ins.bytes_hex(),
                ins.text(),
                c
            );
        }
        if att {
            println!("; disassembly (AT&T)");
            for ins in &f.instructions {
                let (mnem, ops) = if matches!(
                    db.isa.as_str(),
                    "x86_64" | "i386" | "i486" | "i586" | "pentium"
                ) {
                    decompilation_craft::isa::x86_64::to_att_ins(ins)
                } else {
                    (ins.mnemonic.clone(), ins.operands.clone())
                };
                if ops.is_empty() {
                    println!("  {:08X}  {}", ins.addr, mnem);
                } else {
                    println!("  {:08X}  {} {}", ins.addr, mnem, ops);
                }
            }
        }
        println!();
    }
    0
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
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
    out.push('"');
    out
}

fn json_opt(v: &Option<String>) -> String {
    v.as_deref()
        .map(json_escape)
        .unwrap_or_else(|| "null".to_string())
}

fn run_dump_config(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1) else {
        eprintln!("--dump-config needs a FILE\n{USAGE}");
        return 2;
    };
    let db = match load_database(path) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let functions: Vec<String> = db
        .functions
        .iter()
        .map(|f| {
            format!(
                "{{\"name\":{},\"addr\":\"0x{:x}\",\"end\":\"0x{:x}\",\"prototype\":{},\"instructions\":{},\"lines\":{}}}",
                json_escape(&f.name),
                f.addr,
                f.end,
                json_escape(&f.prototype),
                f.instructions.len(),
                f.pseudo.len()
            )
        })
        .collect();
    let segments: Vec<String> = db
        .segments
        .iter()
        .map(|s| {
            format!(
                "{{\"name\":{},\"addr\":\"0x{:x}\",\"size\":{},\"executable\":{}}}",
                json_escape(&s.name),
                s.addr,
                s.data.len(),
                s.executable
            )
        })
        .collect();
    let imports: Vec<String> = db.imports.iter().map(|i| json_escape(&i.name)).collect();
    let types: Vec<String> = db
        .local_types
        .iter()
        .map(|t| {
            let fields: Vec<String> = t
                .fields
                .iter()
                .map(|(ty, name, off)| {
                    format!(
                        "{{\"type\":{},\"name\":{},\"offset\":{}}}",
                        json_escape(ty),
                        json_escape(name),
                        off
                    )
                })
                .collect();
            format!(
                "{{\"name\":{},\"size\":{},\"fields\":[{}]}}",
                json_escape(&t.name),
                t.size,
                fields.join(",")
            )
        })
        .collect();
    println!(
        "{{\"arch\":{},\"format\":{},\"isa\":{},\"compiler\":{},\"assembler\":{},\"calling_convention\":{},\"backend_default\":\"hexrays\",\"functions\":[{}],\"segments\":[{}],\"imports\":[{}],\"types\":[{}]}}",
        json_escape(&db.arch),
        json_escape(&db.format),
        json_escape(&db.isa),
        json_opt(&db.compiler),
        json_opt(&db.assembler),
        json_opt(&db.calling_convention),
        functions.join(","),
        segments.join(","),
        imports.join(","),
        types.join(",")
    );
    0
}

fn mode_file_arg(args: &[String], pos: usize) -> Option<String> {
    if let Some(path) = args.get(pos + 1).filter(|v| !v.starts_with("--")) {
        return Some(path.clone());
    }
    opt_value(args, "--file").filter(|v| !v.starts_with("--"))
}

fn run_list_functions(args: &[String], pos: usize) -> i32 {
    let Some(path) = mode_file_arg(args, pos) else {
        eprintln!("--list-functions needs a FILE\n{USAGE}");
        return 2;
    };
    let db = match load_database(&path) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return 2;
        }
    };
    let mut functions: Vec<&decompilation_craft::model::Function> = db.functions.iter().collect();
    functions.sort_by_key(|f| f.addr);
    for f in functions {
        println!("0x{:x}\t{}\t{}", f.addr, f.name, f.size());
    }
    0
}

fn run_disasm(args: &[String], pos: usize) -> i32 {
    let Some(path) = mode_file_arg(args, pos) else {
        eprintln!("--disasm needs a FILE\n{USAGE}");
        return 2;
    };
    let count = match (
        args.iter().any(|a| a == "--count"),
        opt_value(args, "--count"),
    ) {
        (false, _) => None,
        (true, Some(spec)) if !spec.starts_with("--") => {
            let parsed = spec.parse::<usize>().ok().or_else(|| {
                spec.strip_prefix("0x")
                    .or_else(|| spec.strip_prefix("0X"))
                    .and_then(|h| usize::from_str_radix(h, 16).ok())
            });
            match parsed {
                Some(n) => Some(n),
                None => {
                    eprintln!("--disasm: invalid --count {spec:?}\n{USAGE}");
                    return 2;
                }
            }
        }
        (true, _) => {
            eprintln!("--disasm: --count needs a value\n{USAGE}");
            return 2;
        }
    };
    let addr_spec = opt_value(args, "--addr").filter(|v| !v.starts_with("--"));
    if args.iter().any(|a| a == "--addr") && addr_spec.is_none() {
        eprintln!("--disasm: --addr needs a value\n{USAGE}");
        return 2;
    }
    let db = match load_database(&path) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return 2;
        }
    };
    if db.functions.is_empty() {
        eprintln!("--disasm: no functions in {path}\n{USAGE}");
        return 2;
    }
    let first_by_addr = db
        .functions
        .iter()
        .enumerate()
        .min_by_key(|(_, f)| f.addr)
        .map(|(i, _)| i)
        .expect("non-empty");
    let func_idx = match &addr_spec {
        Some(spec) => {
            if let Some(addr) = parse_hex(spec) {
                match db.function_index_at(addr) {
                    Some(idx) => idx,
                    None => {
                        eprintln!(
                            "--disasm: no function contains addr {spec} (0x{addr:x})\n{USAGE}"
                        );
                        return 2;
                    }
                }
            } else if let Some(idx) = db.function_by_name(spec) {
                idx
            } else {
                eprintln!("--disasm: invalid --addr {spec:?}\n{USAGE}");
                return 2;
            }
        }
        None => match db.entry {
            0 => first_by_addr,
            entry => db.function_index_at(entry).unwrap_or(first_by_addr),
        },
    };
    let func = &db.functions[func_idx];
    let limit = count.unwrap_or(usize::MAX);
    for ins in func.instructions.iter().take(limit) {
        println!(
            "0x{:x}\t{}\t{}\t{:?}",
            ins.addr,
            ins.bytes_hex(),
            ins.text(),
            ins.kind
        );
    }
    0
}

fn sanitize_filename(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        out.push_str("func");
    }
    out
}

fn run_export_decompiled(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1) else {
        eprintln!("--export-decompiled needs a FILE\n{USAGE}");
        return 2;
    };
    let backend_arg = opt_value(args, "--backend");
    let out_path = opt_value(args, "--out").filter(|v| !v.starts_with("--"));
    let export_dir = opt_value(args, "--export-dir").filter(|v| !v.starts_with("--"));
    let export_json_flag = args.iter().any(|a| a == "--export-json");
    let export_json = opt_value(args, "--export-json")
        .filter(|v| !v.starts_with("--"))
        .or_else(|| {
            if export_json_flag {
                Some("decompiled.json".to_string())
            } else {
                None
            }
        });

    let (mut db, project_state) = match load_database_with_state(path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let backend = backend_arg.unwrap_or_else(|| {
        project_state
            .as_ref()
            .map(|s| s.backend.clone())
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "hexrays".to_string())
    });

    let mut host = PluginHost::new();
    for m in apply_plugin_dirs(&mut host) {
        eprintln!("{m}");
    }
    if let Some(plugin) = opt_value(args, "--plugin") {
        match load_plugin_dispatch(&mut host, std::path::Path::new(&plugin)) {
            Ok(name) => eprintln!("[Plugin] loaded {name}"),
            Err(e) => {
                eprintln!("[Plugin] load failed: {e}");
                return 3;
            }
        }
    }
    if let Some(libmatch_path) = libmatch_path(args) {
        match std::fs::read_to_string(&libmatch_path) {
            Ok(text) => match decompilation_craft::signatures::libmatch::parse_db(&text) {
                Ok(sigs) => {
                    let msgs = decompilation_craft::signatures::libmatch::apply(&mut db, &sigs);
                    for m in msgs {
                        eprintln!("{m}");
                    }
                }
                Err(e) => {
                    eprintln!("--libmatch: {e}");
                    return 3;
                }
            },
            Err(e) => {
                eprintln!("--libmatch: {e}");
                return 3;
            }
        }
    }
    if let Some(pdb_path) = opt_value(args, "--pdb") {
        match decompilation_craft::symbols::apply_pdb_file(&mut db, std::path::Path::new(&pdb_path))
        {
            Ok(msgs) => {
                for m in msgs {
                    eprintln!("{m}");
                }
            }
            Err(e) => {
                eprintln!("--pdb: {e}");
                return 3;
            }
        }
    }
    let ctx = PluginContext::from_db(&db);
    for m in host.init_all(&ctx) {
        eprintln!("{m}");
    }
    let msgs = decompilation_craft::plugins::redecompile_with_plugins(&host, &mut db, &backend);
    for m in msgs {
        eprintln!("{m}");
    }
    for m in &db.load_messages {
        eprintln!("{m}");
    }

    let spec = decompilation_craft::export::backend_export_spec(&backend);
    let c_text = decompilation_craft::export::export_decompiled_text(&db, &backend);
    eprintln!(
        "[*] Exporting as {} (backend={}, .{})",
        spec.language_name, backend, spec.extension
    );
    let mut wrote_any = false;

    if let Some(out) = out_path.as_deref() {
        if let Err(e) = std::fs::write(out, &c_text) {
            eprintln!("--out: {e}");
            return 3;
        }
        eprintln!("[*] wrote {}", out);
        wrote_any = true;
    }

    if let Some(dir) = export_dir.as_deref() {
        let dir_path = std::path::Path::new(dir);
        if let Err(e) = std::fs::create_dir_all(dir_path) {
            eprintln!("--export-dir: {e}");
            return 3;
        }
        for func in &db.functions {
            let name = sanitize_filename(&func.name);
            let file = dir_path.join(spec.filename(&format!("{name}_{:X}", func.addr)));
            let mut text = spec.format_header(&format!("{} @ {:#X}", func.name, func.addr));
            for line in &func.pseudo {
                text.push_str(&line.plain());
                text.push('\n');
            }
            if let Err(e) = std::fs::write(&file, text) {
                eprintln!("--export-dir: {}: {e}", file.display());
                return 3;
            }
        }
        let all = dir_path.join(spec.filename("all"));
        if let Err(e) = std::fs::write(&all, &c_text) {
            eprintln!("--export-dir: {}: {e}", all.display());
            return 3;
        }
        eprintln!("[*] wrote {} functions to {}", db.functions.len(), dir);
        wrote_any = true;
    }

    if let Some(json_path) = export_json.as_deref() {
        let json = decompilation_craft::app::export_db_decompiled_json(&db, &backend);
        if let Err(e) = std::fs::write(json_path, json) {
            eprintln!("--export-json: {e}");
            return 3;
        }
        eprintln!("[*] wrote {}", json_path);
        wrote_any = true;
    }

    if !wrote_any {
        print!("{c_text}");
    }
    0
}

/// Load, plugin-init and redecompile like `--export-decompiled`, for the
/// PDF/print modes. On failure the message is printed and Err carries the
/// exit code (3).
fn load_decompiled_db(args: &[String], path: &str) -> Result<(Database, String), i32> {
    let (mut db, project_state) = match load_database_with_state(path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return Err(3);
        }
    };
    let backend = opt_value(args, "--backend").unwrap_or_else(|| {
        project_state
            .as_ref()
            .map(|s| s.backend.clone())
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "hexrays".to_string())
    });

    let mut host = PluginHost::new();
    for m in apply_plugin_dirs(&mut host) {
        eprintln!("{m}");
    }
    if let Some(plugin) = opt_value(args, "--plugin") {
        match load_plugin_dispatch(&mut host, std::path::Path::new(&plugin)) {
            Ok(name) => eprintln!("[Plugin] loaded {name}"),
            Err(e) => {
                eprintln!("[Plugin] load failed: {e}");
                return Err(3);
            }
        }
    }
    if let Some(libmatch_path) = libmatch_path(args) {
        match std::fs::read_to_string(&libmatch_path) {
            Ok(text) => match decompilation_craft::signatures::libmatch::parse_db(&text) {
                Ok(sigs) => {
                    let msgs = decompilation_craft::signatures::libmatch::apply(&mut db, &sigs);
                    for m in msgs {
                        eprintln!("{m}");
                    }
                }
                Err(e) => {
                    eprintln!("--libmatch: {e}");
                    return Err(3);
                }
            },
            Err(e) => {
                eprintln!("--libmatch: {e}");
                return Err(3);
            }
        }
    }
    if let Some(pdb_path) = opt_value(args, "--pdb") {
        match decompilation_craft::symbols::apply_pdb_file(&mut db, std::path::Path::new(&pdb_path))
        {
            Ok(msgs) => {
                for m in msgs {
                    eprintln!("{m}");
                }
            }
            Err(e) => {
                eprintln!("--pdb: {e}");
                return Err(3);
            }
        }
    }
    let ctx = PluginContext::from_db(&db);
    for m in host.init_all(&ctx) {
        eprintln!("{m}");
    }
    let msgs = decompilation_craft::plugins::redecompile_with_plugins(&host, &mut db, &backend);
    for m in msgs {
        eprintln!("{m}");
    }
    for m in &db.load_messages {
        eprintln!("{m}");
    }
    Ok((db, backend))
}

fn run_export_pdf(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1) else {
        eprintln!("--export-pdf needs a FILE\n{USAGE}");
        return 2;
    };
    let out = opt_value(args, "--out")
        .filter(|v| !v.starts_with("--"))
        .unwrap_or_else(|| "decompiled.pdf".to_string());
    let (db, backend) = match load_decompiled_db(args, path) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let text = decompilation_craft::app::export_db_decompiled_text(&db, &backend);
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let title = format!("{} - all functions", db.title);
    match decompilation_craft::pdf::write_pdf(std::path::Path::new(&out), &title, &lines) {
        Ok(()) => {
            eprintln!("[*] wrote {} ({} lines)", out, lines.len());
            0
        }
        Err(e) => {
            eprintln!("--export-pdf: {e}");
            3
        }
    }
}

fn run_print_decompiled(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1) else {
        eprintln!("--print-decompiled needs a FILE\n{USAGE}");
        return 2;
    };
    let (db, backend) = match load_decompiled_db(args, path) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let text = decompilation_craft::app::export_db_decompiled_text(&db, &backend);
    let title = format!("{} - all functions", db.title);
    match decompilation_craft::print::print_text(&title, &text) {
        Ok(()) => {
            eprintln!("[*] printed {title}");
            0
        }
        Err(e) => {
            eprintln!("--print-decompiled: {e}");
            3
        }
    }
}

fn run_list_plugins(args: &[String], pos: usize) -> i32 {
    let dir_s = args
        .get(pos + 1)
        .filter(|v| !v.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| ".".to_string());
    let dir = std::path::Path::new(&dir_s);
    if !dir.is_dir() {
        eprintln!("--list-plugins: directory not found: {dir_s}\n{USAGE}");
        return 2;
    }
    for info in PluginHost::list_manifests(dir) {
        println!(
            "{}\t{}\t{}\t{}",
            info.name,
            info.version,
            info.entry,
            info.manifest.display()
        );
    }
    0
}

fn run_load_plugin(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1) else {
        eprintln!("--load-plugin needs a FILE\n{USAGE}");
        return 2;
    };
    let mut db = match opt_value(args, "--file") {
        Some(file) => match load_database(&file) {
            Ok(db) => db,
            Err(e) => {
                eprintln!("{e}");
                return 3;
            }
        },
        None => decompilation_craft::sample::demo_database(),
    };
    let mut host = PluginHost::new();
    for m in apply_plugin_dirs(&mut host) {
        println!("{m}");
    }
    match load_plugin_dispatch(&mut host, std::path::Path::new(path)) {
        Ok(name) => println!("[Plugin] loaded {name}"),
        Err(e) => {
            println!("[Plugin] load failed: {e}");
            return 3;
        }
    }
    let ctx = PluginContext::from_db(&db);
    for m in host.init_all(&ctx) {
        println!("{m}");
    }
    for (name, ok) in host.agree_all(&ctx) {
        println!("[Plugin] {name} agree() -> {ok}");
    }
    for (name, _, _, _) in host.names() {
        for line in host.run_plugin(&name) {
            println!("{line}");
        }
    }
    let msgs = decompilation_craft::plugins::redecompile_with_plugins(&host, &mut db, "hexrays");
    for m in msgs {
        println!("{m}");
    }
    if let Some(f) = db.functions.first() {
        println!("=== {} @ {:X} (after plugin hooks) ===", f.name, f.addr);
        for line in &f.pseudo {
            println!("{}", line.plain());
        }
    }
    0
}

fn run_idc(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1) else {
        eprintln!("--idc needs a SCRIPT.idc FILE\n{USAGE}");
        return 2;
    };
    let source = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{path}: {e}");
            return 3;
        }
    };
    let mut db = match opt_value(args, "--file") {
        Some(file) => match load_database(&file) {
            Ok(db) => db,
            Err(e) => {
                eprintln!("{e}");
                return 3;
            }
        },
        None => decompilation_craft::sample::demo_database(),
    };
    let (result, lines, renames, comments) = {
        let mut host = decompilation_craft::idc_host::DatabaseIdcHost::new(&mut db);
        let (result, lines) = decompilation_craft::idc::run_script_capturing(&source, &mut host);
        let renames = std::mem::take(&mut host.renames);
        let comments = std::mem::take(&mut host.comments);
        (result, lines, renames, comments)
    };
    for line in &lines {
        println!("{line}");
    }
    for (addr, name) in &renames {
        println!("[IDC] rename 0x{addr:X} -> {name}");
    }
    for (addr, text) in &comments {
        println!("[IDC] comment 0x{addr:X}: {text}");
    }
    decompilation_craft::idc_host::apply_recorded_changes(&mut db, &renames, &comments);
    if let Some(out_path) = opt_value(args, "--save-project") {
        let state = decompilation_craft::project::ProjectState::default();
        let text = decompilation_craft::project::save(&db, &state);
        match std::fs::write(&out_path, text) {
            Ok(()) => println!("[IDC] saved project {out_path}"),
            Err(e) => {
                eprintln!("[IDC] save failed: {e}");
                return 3;
            }
        }
    }
    match result {
        Ok(value) => {
            // A script ending in an assignment has no result value;
            // only print an explicit IDC return expression.
            if !matches!(
                value,
                decompilation_craft::scripting::idc::IdcValue::Invalid
            ) {
                println!("{}", decompilation_craft::idc_host::format_value(&value));
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            3
        }
    }
}

/// `--python SCRIPT.py [--file DB] [--save-project OUT] [--python-dir DIR]
/// [-- ARGS...]`: run a Python script using IDA's Python API against
/// the loaded database, via the subprocess broker in
/// `scripting::python_host`. Exit codes mirror `--idc`: 2 for a
/// missing script argument, 3 for load/spawn/script failures.
fn run_python(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1).filter(|v| !v.starts_with("--")) else {
        eprintln!("--python needs a SCRIPT.py FILE\n{USAGE}");
        return 2;
    };
    if !std::path::Path::new(path).is_file() {
        eprintln!("{path}: no such file");
        return 3;
    }
    let (mut db, state) = match opt_value(args, "--file") {
        Some(file) => match load_database_with_state(&file) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{e}");
                return 3;
            }
        },
        None => (decompilation_craft::sample::demo_database(), None),
    };
    let Some(python_dir) = decompilation_craft::python_host::find_python_dir(
        opt_value(args, "--python-dir").as_deref(),
    ) else {
        eprintln!(
            "[python] python shim directory not found (looked in --python-dir, \
             $DC_PYTHON_DIR, <exe>/python, ./python and the source tree); \
             see docs/PYTHON_API.md"
        );
        return 3;
    };
    let script_args: Vec<String> = match args.iter().position(|a| a == "--") {
        Some(sep) => args[sep + 1..].to_vec(),
        None => Vec::new(),
    };
    let (returned_db, code) =
        decompilation_craft::python_host::execute(db, path, &script_args, &python_dir);
    db = returned_db;
    if let Some(out_path) = opt_value(args, "--save-project") {
        let mut save_state = state.unwrap_or_default();
        if save_state.backend.is_empty() {
            save_state.backend = "hexrays".to_string();
        }
        let text = decompilation_craft::project::save(&db, &save_state);
        match std::fs::write(&out_path, text) {
            Ok(()) => println!("[python] saved project {out_path}"),
            Err(e) => {
                eprintln!("[python] save failed: {e}");
                return 3;
            }
        }
    }
    if code != 0 {
        eprintln!("[python] {path} failed (see stderr above)");
    }
    code
}

fn run_debug_gdb(args: &[String], pos: usize) -> i32 {
    let Some(addr) = args.get(pos + 1) else {
        eprintln!("--debug-gdb needs HOST:PORT\n{USAGE}");
        return 2;
    };
    let arch = opt_value(args, "--arch").unwrap_or_else(|| "x86_64".to_string());
    let mut breakpoints: Vec<u64> = Vec::new();
    let db = opt_value(args, "--file").and_then(|p| load_database(&p).ok());
    for w in args.windows(2) {
        if w[0] == "--breakpoint" {
            let spec = &w[1];
            if let Some(a) = parse_hex(spec) {
                breakpoints.push(a);
            } else if let Some(db) = db.as_ref() {
                if let Some(idx) = db.function_by_name(spec) {
                    breakpoints.push(db.functions[idx].addr);
                } else if spec == "entry" && db.entry != 0 {
                    breakpoints.push(db.entry);
                } else {
                    eprintln!("unknown breakpoint {spec}");
                    return 2;
                }
            } else {
                eprintln!("symbol breakpoint '{spec}' needs --file <binary>");
                return 2;
            }
        }
    }
    match decompilation_craft::debugger::headless_gdb_session(addr, &arch, &breakpoints) {
        Ok(lines) => {
            for l in lines {
                println!("{l}");
            }
            0
        }
        Err(e) => {
            eprintln!("[gdb] {e}");
            3
        }
    }
}

fn run_debug(args: &[String], pos: usize) -> i32 {
    let Some(path) = args.get(pos + 1) else {
        eprintln!("--debug-run needs a FILE\n{USAGE}");
        return 2;
    };
    if path == "-" {
        eprintln!("--debug-run needs a real executable path");
        return 2;
    }
    let db = match load_database(path) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{e}");
            return 3;
        }
    };
    let expected_base = db.segments.iter().map(|s| s.addr).min().unwrap_or(0);
    let mut breakpoints: Vec<u64> = Vec::new();
    for w in args.windows(2) {
        if w[0] == "--breakpoint" {
            let spec = &w[1];
            if let Some(addr) = parse_hex(spec) {
                breakpoints.push(addr);
            } else if let Some(idx) = db.function_by_name(spec) {
                breakpoints.push(db.functions[idx].addr);
            } else if spec == "entry" && db.entry != 0 {
                breakpoints.push(db.entry);
            } else {
                eprintln!("unknown breakpoint {spec}");
                return 2;
            }
        }
    }
    if breakpoints.is_empty() {
        if let Some(idx) = db.function_by_name("main") {
            breakpoints.push(db.functions[idx].addr);
        } else if db.entry != 0 {
            breakpoints.push(db.entry);
        }
    }
    match decompilation_craft::debugger::headless_session(
        std::path::Path::new(path),
        expected_base,
        &breakpoints,
    ) {
        Ok(lines) => {
            for l in lines {
                println!("{l}");
            }
            0
        }
        Err(e) => {
            eprintln!("[debug] {e}");
            3
        }
    }
}

/// MCP stdio server: stdout is protocol-only, all logs go to stderr,
/// clean exit on EOF. Handled before GUI startup in `main`.
fn run_mcp() -> i32 {
    eprintln!("[mcp] decompilation-craft MCP server on stdio (one JSON-RPC message per line)");
    let mut server = decompilation_craft::mcp::McpServer::new();
    server.serve_stdio();
    eprintln!("[mcp] stdin closed, exiting");
    0
}

fn run_gui(file: Option<String>) {
    // Load settings once here for the initial window size; the app
    // loads the same file again in `DecompApp::new` to apply the rest.
    // The second load is read-only and consistent (nothing writes in
    // between), so the double load is harmless.
    let initial = decompilation_craft::settings::Settings::load(
        &decompilation_craft::settings::Settings::path_from_env(),
    );
    let (width, height) = if initial.window_w > 0 && initial.window_h > 0 {
        (initial.window_w as f32, initial.window_h as f32)
    } else {
        (1440.0, 900.0)
    };
    // Window icon: HexCraft's bundled set (packaging/icons/, macOS grid
    // variant on macOS), decoded the same way HexCraft does it.
    #[cfg(target_os = "macos")]
    let png: &[u8] = include_bytes!("../packaging/macos/icon.png");
    #[cfg(not(target_os = "macos"))]
    let png: &[u8] = include_bytes!("../packaging/icons/64.png");
    let icon = eframe::icon_data::from_png_bytes(png).expect("the compiled-in icon is a valid PNG");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([width, height])
            .with_title("DecompilationCraft")
            .with_icon(icon),
        ..Default::default()
    };
    let file = file.map(PathBuf::from);
    eframe::run_native(
        "DecompilationCraft",
        options,
        Box::new(move |_cc| {
            let mut app = DecompApp::new();
            app.system_theme = desktop::system_theme();
            if let Some(path) = &file {
                app.open_path(path.clone());
            }
            Ok(Box::new(app))
        }),
    )
    .expect("failed to run eframe");
}
