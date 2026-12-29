//! Host side of the IDA-style Python bindings (`--python` mode).
//!
//! There is no embedded interpreter (pyo3 is not vendored in this
//! tree, and this crate deliberately has no serde dependency). The
//! binary spawns `python3 -u -m dc_runner <script>` with
//! `PYTHONPATH` pointed at the `python/` shim package in this
//! repository, and brokers one JSON object per line over the
//! child's stdin/stdout. The runner replaces the script's
//! `sys.stdout` with a forwarding writer, so user output arrives
//! here as broker `stdout` requests and is written verbatim to
//! this process's stdout; the child's stderr is inherited, so
//! tracebacks pass through untouched.
//!
//! Request (python -> host): `{"id":N,"verb":"...","args":[...]}`.
//! Response (host -> python): `{"id":N,"ok":true,"result":...}` or
//! `{"id":N,"ok":false,"kind":"NotImplemented"|"Error","error":"..."}`.
//! Bytes travel as `{"__b":"<hex>"}`.
//!
//! The generic `idc` verb delegates to a fresh
//! [`DatabaseIdcHost`] per call (the same operations the IDC
//! interpreter uses) and applies recorded renames/comments to the
//! database immediately, so later calls in the same script see
//! them. The IDC host's per-session state (enum registry, struct
//! id registry, member sizes/comments, open files, `Batch` flag)
//! is carried across broker calls in an
//! [`crate::idc_host::IdcRetainedState`] held by `PythonHost`;
//! struct definitions themselves live in `db.local_types`.
//! Richer verbs (`list_functions`, `decompile`, `xrefs_to`, ...)
//! query the [`Database`] directly.

use crate::idc::{IdcHost, IdcValue};
use crate::idc_host::{DatabaseIdcHost, IdcRetainedState, apply_recorded_changes};
use crate::mcp::{Json, parse_json};
use crate::model::{Database, InstrKind};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

// Xref type codes reported to the Python shims (IDA's fl_CN/fl_JN/
// fl_JF/fl_F and dr_R). Callers should rely on `iscode`; the exact
// numeric type is approximate (see docs/PYTHON_API.md).
const XREF_CODE_CALL: u64 = 17;
const XREF_CODE_JUMP: u64 = 19;
const XREF_CODE_COND_JUMP: u64 = 18;
const XREF_CODE_FLOW: u64 = 20;
const XREF_DATA_READ: u64 = 3;

const MAX_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_ADD_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum byte length of one broker request line (child -> host).
pub const MAX_BROKER_REQUEST_BYTES: usize = 16 * 1024 * 1024;
/// Maximum byte length of one broker response line (host -> child).
/// `read_bytes` can return 16 MiB encoded as 32 MiB of hex plus framing.
pub const MAX_BROKER_RESPONSE_BYTES: usize = 48 * 1024 * 1024;

/// The `python/` shim directory for this build: `--python-dir`,
/// `$DC_PYTHON_DIR`, `<exe>/python`, `<exe>/../python`,
/// `<exe>/../../python` (a `target/<profile>/` binary), `./python`,
/// or the compile-time manifest directory (source-tree builds).
/// The first candidate containing `dc_runner.py` wins.
pub fn find_python_dir(explicit: Option<&str>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = explicit {
        candidates.push(PathBuf::from(dir));
    }
    if let Ok(dir) = std::env::var("DC_PYTHON_DIR")
        && !dir.is_empty()
    {
        candidates.push(PathBuf::from(dir));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join("python"));
        candidates.push(exe_dir.join("../python"));
        candidates.push(exe_dir.join("../../python"));
    }
    candidates.push(PathBuf::from("python"));
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python"));
    candidates
        .into_iter()
        .find(|dir| dir.join("dc_runner.py").is_file())
}

/// Python interpreter to spawn: `$DC_PYTHON3` or `python3`.
pub fn python3_program() -> String {
    std::env::var("DC_PYTHON3")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "python3".to_string())
}

/// Broker host holding the one loaded database.
pub struct PythonHost {
    pub db: Database,
    /// IDC-host state carried across `idc` broker calls (enum and
    /// struct-id registries, member sizes/comments, open files).
    idc_state: IdcRetainedState,
}

impl PythonHost {
    pub fn new(db: Database) -> Self {
        Self {
            db,
            idc_state: IdcRetainedState::default(),
        }
    }

    /// Handle one broker request line; returns the response line.
    /// `Err` is a fatal protocol error (the caller kills the child
    /// and exits 3); ordinary verb failures are encoded in the
    /// response for the Python shim to raise.
    pub fn handle_line(&mut self, line: &str) -> Result<String, String> {
        let content_len = line.trim_end_matches(|c| c == '\n' || c == '\r').len();
        if content_len > MAX_BROKER_REQUEST_BYTES {
            return Err(format!(
                "broker request line exceeds {MAX_BROKER_REQUEST_BYTES} bytes"
            ));
        }
        if line.trim().is_empty() {
            return Err("blank broker line".to_string());
        }
        let request =
            parse_json(line.trim()).map_err(|e| format!("unparseable broker request: {e}"))?;
        if !matches!(request, Json::Obj(_)) {
            return Err("broker request is not a JSON object".to_string());
        }
        let id = request.get("id").cloned().unwrap_or(Json::Null);
        let verb = request
            .get("verb")
            .and_then(Json::as_str)
            .ok_or("broker request missing string 'verb'")?
            .to_string();
        let args: Vec<Json> = match request.get("args") {
            Some(Json::Arr(items)) => items.clone(),
            Some(Json::Null) | None => Vec::new(),
            _ => return Err("broker request 'args' is not an array".to_string()),
        };
        let (result, failure) = match self.dispatch(&verb, &args) {
            Ok(result) => (result, None),
            Err((not_implemented, message)) => (Json::Null, Some((not_implemented, message))),
        };
        let mut pairs = vec![
            ("id".to_string(), id),
            ("ok".to_string(), Json::Bool(failure.is_none())),
            ("result".to_string(), result),
        ];
        if let Some((not_implemented, message)) = failure {
            pairs.push((
                "kind".to_string(),
                Json::Str(
                    if not_implemented {
                        "NotImplemented"
                    } else {
                        "Error"
                    }
                    .to_string(),
                ),
            ));
            pairs.push(("error".to_string(), Json::Str(message)));
        }
        Ok(Json::Obj(pairs).to_string_compact())
    }

    fn dispatch(&mut self, verb: &str, args: &[Json]) -> Result<Json, (bool, String)> {
        match verb {
            "ping" => Ok(Json::Str("pong".to_string())),
            "stdout" | "msg" => {
                let text = arg_str(args, 0);
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(text.as_bytes());
                let _ = out.flush();
                Ok(Json::Null)
            }
            "idc" => {
                // The Python client sends [name, [arg, ...]]; unwrap
                // the inner list so host arms see flat arguments.
                let name = arg_str(args, 0);
                let flat: Vec<Json> = match args.get(1) {
                    Some(Json::Arr(items)) => items.clone(),
                    _ => args.get(1..).unwrap_or_default().to_vec(),
                };
                self.call_idc(&name, &flat)
            }
            "info" => Ok(self.info_json()),
            "list_functions" => Ok(Json::Arr(
                self.sorted_functions()
                    .iter()
                    .map(|f| function_json(f))
                    .collect(),
            )),
            "function_at" => Ok(self
                .db
                .function_index_at(arg_ea(args, 0))
                .map(|idx| function_json(&self.db.functions[idx]))
                .unwrap_or(Json::Null)),
            "instruction_at" => Ok(self
                .instruction_at(arg_ea(args, 0))
                .map(instruction_json)
                .unwrap_or(Json::Null)),
            "heads" => {
                let start = arg_ea(args, 0);
                let end = arg_ea(args, 1);
                let unbounded = end == u64::MAX || end == 0;
                Ok(Json::Arr(
                    self.head_addrs()
                        .into_iter()
                        .filter(|addr| *addr >= start && (unbounded || *addr < end))
                        .map(|addr| Json::UInt(addr))
                        .collect(),
                ))
            }
            "segments" => Ok(Json::Arr(
                self.db.segments.iter().map(segment_json).collect(),
            )),
            "segment_at" => Ok(self
                .db
                .segments
                .iter()
                .find(|seg| seg.contains(arg_ea(args, 0)))
                .map(segment_json)
                .unwrap_or(Json::Null)),
            "segment_by_name" => {
                let name = arg_str(args, 0);
                Ok(self
                    .db
                    .segments
                    .iter()
                    .find(|seg| seg.name == name)
                    .map(segment_json)
                    .unwrap_or(Json::Null))
            }
            "set_segment_name" => {
                let ea = arg_ea(args, 0);
                let name = arg_str(args, 1);
                Ok(Json::Bool(self.set_segment_name(ea, &name)))
            }
            "add_segment" => {
                let ea = arg_ea(args, 0);
                let end = arg_ea(args, 1);
                let name = arg_str(args, 2);
                let flags = arg_ea(args, 3);
                Ok(Json::Bool(self.add_segment(ea, end, &name, flags)))
            }
            "strings" => Ok(Json::Arr(
                self.db
                    .strings
                    .iter()
                    .map(|s| {
                        Json::Obj(vec![
                            ("ea".into(), Json::UInt(s.addr)),
                            ("text".into(), Json::Str(s.text.clone())),
                            ("len".into(), Json::UInt(s.text.len() as u64)),
                        ])
                    })
                    .collect(),
            )),
            "names" => Ok(Json::Arr(
                self.name_list()
                    .into_iter()
                    .map(|pair| name_json(&pair))
                    .collect(),
            )),
            "imports" => Ok(Json::Arr(
                self.db
                    .imports
                    .iter()
                    .map(|imp| {
                        Json::Obj(vec![
                            ("ea".into(), imp.addr.map(Json::UInt).unwrap_or(Json::Null)),
                            ("name".into(), Json::Str(imp.name.clone())),
                        ])
                    })
                    .collect(),
            )),
            "structs" => Ok(Json::Arr(
                self.db
                    .local_types
                    .iter()
                    .enumerate()
                    .map(|(idx, ty)| {
                        Json::Obj(vec![
                            ("id".into(), Json::UInt(idx as u64 + 1)),
                            ("name".into(), Json::Str(ty.name.clone())),
                            ("size".into(), Json::UInt(ty.size as u64)),
                            (
                                "members".into(),
                                Json::Arr(
                                    ty.fields
                                        .iter()
                                        .map(|(kind, mname, off)| {
                                            Json::Obj(vec![
                                                ("name".into(), Json::Str(mname.clone())),
                                                ("offset".into(), Json::UInt(*off as u64)),
                                                ("type".into(), Json::Str(kind.clone())),
                                                (
                                                    "size".into(),
                                                    Json::UInt(implied_member_size(kind) as u64),
                                                ),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            )),
            "xrefs_to" => Ok(Json::Arr(self.xrefs_to(arg_ea(args, 0)))),
            "xrefs_from" => Ok(Json::Arr(self.xrefs_from(arg_ea(args, 0)))),
            "add_cref" => {
                let frm = arg_ea(args, 0);
                let to = arg_ea(args, 1);
                let ty = arg_ea(args, 2);
                Ok(Json::Bool(self.add_cref(frm, to, ty)))
            }
            "del_cref" => {
                let frm = arg_ea(args, 0);
                let to = arg_ea(args, 1);
                let ty = arg_ea(args, 2);
                Ok(Json::Bool(self.del_cref(frm, to, ty)))
            }
            "entry_points" => Ok(Json::Arr(self.entry_points())),
            "decompile" => self.decompile(arg_ea(args, 0), &arg_str(args, 1)),
            "read_bytes" => {
                let ea = arg_ea(args, 0);
                let len = arg_usize(args, 1).unwrap_or(0).min(MAX_READ_BYTES);
                let exists = self.db.segments.iter().any(|seg| seg.contains(ea));
                let bytes = self.db.bytes_at(ea, len);
                Ok(Json::Obj(vec![
                    ("exists".into(), Json::Bool(exists)),
                    ("data".into(), bytes_json(&bytes)),
                ]))
            }
            "patch_bytes" => {
                let ea = arg_ea(args, 0);
                let bytes = arg_bytes(args, 1);
                Ok(Json::Bool(self.patch_bytes(ea, &bytes)))
            }
            other => Err((true, format!("unsupported python broker verb '{other}'"))),
        }
    }

    /// Delegate one IDC-host operation. Recorded renames/comments
    /// are applied to the database before returning (and a rename
    /// of a data symbol replaces its previous name).
    fn call_idc(&mut self, name: &str, args: &[Json]) -> Result<Json, (bool, String)> {
        let values: Vec<IdcValue> = args.iter().map(json_to_idc).collect();
        let (result, renames, comments) = {
            let state = std::mem::take(&mut self.idc_state);
            let mut host = DatabaseIdcHost::new_with_retained_state(&mut self.db, state);
            let result = host.call(name, &values);
            let renames = std::mem::take(&mut host.renames);
            let comments = std::mem::take(&mut host.comments);
            self.idc_state = host.take_retained_state();
            (result, renames, comments)
        };
        apply_recorded_changes(&mut self.db, &renames, &comments);
        for (addr, new_name) in &renames {
            if !self.db.functions.iter().any(|f| f.addr == *addr)
                && let Some(slot) = self.db.data_symbols.iter_mut().find(|(a, _)| a == addr)
            {
                slot.1 = new_name.clone();
            }
        }
        match result {
            Ok(value) => Ok(idc_to_json(&value)),
            Err(e) => Err((e.starts_with("unknown IDC function"), e)),
        }
    }

    fn info_json(&self) -> Json {
        Json::Obj(vec![
            ("title".into(), Json::Str(self.db.title.clone())),
            ("arch".into(), Json::Str(self.db.arch.clone())),
            ("isa".into(), Json::Str(self.db.isa.clone())),
            ("format".into(), Json::Str(self.db.format.clone())),
            ("entry".into(), Json::UInt(self.db.entry)),
            ("min_ea".into(), Json::UInt(self.min_ea())),
            ("max_ea".into(), Json::UInt(self.max_ea())),
            (
                "input_path".into(),
                Json::Str(
                    self.db
                        .path
                        .as_deref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                ),
            ),
            ("compiler".into(), opt_str_json(&self.db.compiler)),
            ("assembler".into(), opt_str_json(&self.db.assembler)),
            (
                "calling_convention".into(),
                opt_str_json(&self.db.calling_convention),
            ),
        ])
    }

    fn min_ea(&self) -> u64 {
        self.db
            .segments
            .iter()
            .map(|s| s.addr)
            .min()
            .or_else(|| self.db.functions.iter().map(|f| f.addr).min())
            .unwrap_or(0)
    }

    fn max_ea(&self) -> u64 {
        self.db
            .segments
            .iter()
            .map(|s| s.end())
            .max()
            .or_else(|| self.db.functions.iter().map(|f| f.end).max())
            .unwrap_or(0)
    }

    fn sorted_functions(&self) -> Vec<&crate::model::Function> {
        let mut fns: Vec<&crate::model::Function> = self.db.functions.iter().collect();
        fns.sort_by_key(|f| f.addr);
        fns
    }

    fn instruction_at(&self, ea: u64) -> Option<&crate::model::Instruction> {
        self.db
            .functions
            .iter()
            .flat_map(|f| f.instructions.iter())
            .find(|ins| ins.addr == ea)
    }

    fn head_addrs(&self) -> Vec<u64> {
        let mut addrs: Vec<u64> = self
            .db
            .functions
            .iter()
            .flat_map(|f| f.instructions.iter().map(|ins| ins.addr))
            .collect();
        addrs.sort_unstable();
        addrs.dedup();
        addrs
    }

    fn name_list(&self) -> Vec<(u64, String)> {
        let mut out: Vec<(u64, String)> = Vec::new();
        let push = |ea: u64, name: &str, out: &mut Vec<(u64, String)>| {
            if !out.iter().any(|(a, _)| *a == ea) {
                out.push((ea, name.to_string()));
            }
        };
        for f in &self.db.functions {
            push(f.addr, &f.name.clone(), &mut out);
        }
        for imp in &self.db.imports {
            if let Some(addr) = imp.addr {
                push(addr, &imp.name.clone(), &mut out);
            }
        }
        for (addr, name) in &self.db.data_symbols {
            push(*addr, &name.clone(), &mut out);
        }
        out.sort_by_key(|(ea, _)| *ea);
        out
    }

    fn xrefs_to(&self, ea: u64) -> Vec<Json> {
        let mut refs: Vec<(u64, u64, u64, bool)> = Vec::new();
        for func in &self.db.functions {
            for ins in &func.instructions {
                if ins.target == Some(ea) {
                    refs.push((ins.addr, ea, code_xref_type(ins.kind), true));
                }
                if ins.rip_target == Some(ea) {
                    refs.push((ins.addr, ea, XREF_DATA_READ, false));
                }
            }
        }
        for extra in &self.db.extra_xrefs {
            if extra.to == ea && !refs.contains(&(extra.frm, extra.to, extra.ty, extra.iscode)) {
                refs.push((extra.frm, extra.to, extra.ty, extra.iscode));
            }
        }
        refs.sort_by_key(|r| r.0);
        refs.into_iter()
            .map(|(frm, to, ty, iscode)| xref_json(frm, to, ty, iscode))
            .collect()
    }

    fn xrefs_from(&self, ea: u64) -> Vec<Json> {
        let mut refs: Vec<(u64, u64, u64, bool)> = Vec::new();
        if let Some(ins) = self.instruction_at(ea) {
            if let Some(target) = ins.target {
                refs.push((ea, target, code_xref_type(ins.kind), true));
            }
            if let Some(target) = ins.rip_target {
                refs.push((ea, target, XREF_DATA_READ, false));
            }
        }
        for extra in &self.db.extra_xrefs {
            if extra.frm == ea && !refs.contains(&(extra.frm, extra.to, extra.ty, extra.iscode)) {
                refs.push((extra.frm, extra.to, extra.ty, extra.iscode));
            }
        }
        refs.into_iter()
            .map(|(frm, to, ty, iscode)| xref_json(frm, to, ty, iscode))
            .collect()
    }

    fn entry_points(&self) -> Vec<Json> {
        let mut out = Vec::new();
        let mut ordinal = 0u64;
        if self.db.entry != 0 {
            ordinal += 1;
            let name = self
                .db
                .functions
                .iter()
                .find(|f| f.addr == self.db.entry)
                .map(|f| f.name.clone())
                .unwrap_or_else(|| Database::sub_name(self.db.entry));
            out.push(entry_json(ordinal, self.db.entry, &name));
        }
        for imp in &self.db.imports {
            if let Some(addr) = imp.addr {
                ordinal += 1;
                out.push(entry_json(ordinal, addr, &imp.name));
            }
        }
        out
    }

    fn decompile(&self, ea: u64, backend_id: &str) -> Result<Json, (bool, String)> {
        let backend_id = if backend_id.is_empty() {
            "hexrays"
        } else {
            backend_id
        };
        let known: Vec<&str> = crate::decompilers::all().iter().map(|b| b.id()).collect();
        if backend_id != "delphi" && !known.iter().any(|id| *id == backend_id) {
            return Err((
                false,
                format!(
                    "unknown decompiler backend '{backend_id}' (known: {})",
                    known.join(", ")
                ),
            ));
        }
        let idx = self
            .db
            .function_index_at(ea)
            .ok_or_else(|| (false, format!("no function contains address 0x{ea:x}")))?;
        let backend = crate::decompilers::by_id(backend_id);
        let func = &self.db.functions[idx];
        let lines = backend.decompile(&self.db, func);
        let text = lines
            .iter()
            .map(|l| l.plain())
            .collect::<Vec<_>>()
            .join("\n");
        Ok(Json::Str(text))
    }

    fn set_segment_name(&mut self, ea: u64, name: &str) -> bool {
        let Some(seg) = self.db.segments.iter_mut().find(|s| s.contains(ea)) else {
            return false;
        };
        seg.name = name.to_string();
        true
    }

    fn add_segment(&mut self, ea: u64, end: u64, name: &str, flags: u64) -> bool {
        if end <= ea || (end - ea) as usize > MAX_ADD_SEGMENT_BYTES {
            return false;
        }
        if self
            .db
            .segments
            .iter()
            .any(|s| s.addr < end && ea < s.end())
        {
            return false;
        }
        self.db.segments.push(crate::model::Segment {
            name: name.to_string(),
            addr: ea,
            data: vec![0; (end - ea) as usize],
            file_offset: 0,
            executable: flags & 4 != 0,
            writable: flags & 2 != 0,
        });
        true
    }

    fn add_cref(&mut self, frm: u64, to: u64, ty: u64) -> bool {
        if frm == u64::MAX || to == u64::MAX {
            return false;
        }
        // IDA `dr_*` codes (1..=5) are data refs; the rest are code.
        let iscode = !(1..=5).contains(&ty);
        if let Some(ins) = self.instruction_at(frm) {
            let derived = (ins.target == Some(to) && code_xref_type(ins.kind) == ty)
                || (ins.rip_target == Some(to) && ty == XREF_DATA_READ);
            if derived {
                return true;
            }
        }
        if self
            .db
            .extra_xrefs
            .iter()
            .any(|x| x.frm == frm && x.to == to && x.ty == ty)
        {
            return true;
        }
        self.db.extra_xrefs.push(crate::model::ExtraXref {
            frm,
            to,
            ty,
            iscode,
        });
        true
    }

    fn del_cref(&mut self, frm: u64, to: u64, ty: u64) -> bool {
        let before = self.db.extra_xrefs.len();
        self.db
            .extra_xrefs
            .retain(|x| !(x.frm == frm && x.to == to && x.ty == ty));
        self.db.extra_xrefs.len() != before
    }

    fn patch_bytes(&mut self, ea: u64, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return false;
        }
        let Some(seg) = self.db.segments.iter_mut().find(|s| s.contains(ea)) else {
            return false;
        };
        let off = (ea - seg.addr) as usize;
        if seg.data.len().saturating_sub(off) < bytes.len() {
            return false;
        }
        seg.data[off..off + bytes.len()].copy_from_slice(bytes);
        true
    }
}

/// Path-list separator for `PYTHONPATH` on the host platform.
pub fn pythonpath_separator() -> char {
    if cfg!(windows) { ';' } else { ':' }
}

/// Spawn `python3 -u -m dc_runner <script> [args...]` with
/// `PYTHONPATH` set to `python_dir`, broker requests until the
/// child closes its stdout, and return the (possibly mutated)
/// database plus the exit code: 0 on success, 3 on spawn,
/// protocol or script failure (mirroring `--idc`).
pub fn execute(
    db: Database,
    script: &str,
    script_args: &[String],
    python_dir: &std::path::Path,
) -> (Database, i32) {
    let pythonpath = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.is_empty() => {
            format!(
                "{}{}{}",
                python_dir.display(),
                pythonpath_separator(),
                existing
            )
        }
        _ => python_dir.display().to_string(),
    };
    let mut command = Command::new(python3_program());
    command
        .arg("-u")
        .arg("-m")
        .arg("dc_runner")
        .arg(script)
        .args(script_args)
        .env("PYTHONPATH", pythonpath)
        .env("PYTHONUNBUFFERED", "1")
        .env("DC_PYTHON_BROKER", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child: Child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            eprintln!(
                "[python] cannot spawn {}: {e} (set DC_PYTHON3 to a python3 binary)",
                python3_program()
            );
            return (db, 3);
        }
    };
    let mut host = PythonHost::new(db);
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut fatal = false;
    loop {
        let mut line = String::new();
        let limit = (MAX_BROKER_REQUEST_BYTES + 2) as u64;
        match (&mut reader).take(limit).read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let oversized = line.trim_end_matches(|c| c == '\n' || c == '\r').len()
                    > MAX_BROKER_REQUEST_BYTES;
                if oversized {
                    if !line.ends_with('\n') {
                        loop {
                            let mut discard = String::new();
                            match reader.read_line(&mut discard) {
                                Ok(0) | Err(_) => break,
                                Ok(_) if discard.ends_with('\n') => break,
                                Ok(_) => {}
                            }
                        }
                    }
                    eprintln!("[python] broker protocol error: request line too long");
                    fatal = true;
                    break;
                }
                match host.handle_line(&line) {
                    Ok(response) => {
                        if writeln!(stdin, "{response}").is_err() || stdin.flush().is_err() {
                            eprintln!("[python] child closed the broker channel early");
                            fatal = true;
                            break;
                        }
                    }
                    Err(e) => {
                        eprintln!("[python] broker protocol error: {e}");
                        fatal = true;
                        break;
                    }
                }
            }
            Err(e) => {
                eprintln!("[python] broker read error: {e}");
                fatal = true;
                break;
            }
        }
    }
    drop(stdin);
    if fatal {
        let _ = child.kill();
    }
    let code = match child.wait() {
        Ok(status) if status.success() && !fatal => 0,
        _ => 3,
    };
    (host.db, code)
}

fn entry_json(ordinal: u64, ea: u64, name: &str) -> Json {
    Json::Obj(vec![
        ("ordinal".into(), Json::UInt(ordinal)),
        ("ea".into(), Json::UInt(ea)),
        ("name".into(), Json::Str(name.to_string())),
    ])
}

fn name_json((ea, name): &(u64, String)) -> Json {
    Json::Obj(vec![
        ("ea".into(), Json::UInt(*ea)),
        ("name".into(), Json::Str(name.clone())),
    ])
}

fn xref_json(frm: u64, to: u64, ty: u64, iscode: bool) -> Json {
    Json::Obj(vec![
        ("frm".into(), Json::UInt(frm)),
        ("to".into(), Json::UInt(to)),
        ("type".into(), Json::UInt(ty)),
        ("iscode".into(), Json::Bool(iscode)),
    ])
}

fn code_xref_type(kind: InstrKind) -> u64 {
    match kind {
        InstrKind::Call => XREF_CODE_CALL,
        InstrKind::Jump => XREF_CODE_JUMP,
        InstrKind::CondJump => XREF_CODE_COND_JUMP,
        _ => XREF_CODE_FLOW,
    }
}

fn function_json(func: &crate::model::Function) -> Json {
    Json::Obj(vec![
        ("ea".into(), Json::UInt(func.addr)),
        ("end".into(), Json::UInt(func.end)),
        ("name".into(), Json::Str(func.name.clone())),
        ("size".into(), Json::UInt(func.size())),
        ("prototype".into(), Json::Str(func.prototype.clone())),
        ("signature".into(), Json::Str(func.prototype.clone())),
        (
            "params".into(),
            Json::Arr(
                prototype_params(&func.prototype)
                    .iter()
                    .map(|(name, ty)| {
                        Json::Obj(vec![
                            ("name".into(), Json::Str(name.clone())),
                            ("type".into(), Json::Str(ty.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "debug_locals".into(),
            Json::Arr(
                func.debug_locals
                    .iter()
                    .map(|local| Json::Str(local.clone()))
                    .collect(),
            ),
        ),
    ])
}

/// Best-effort `(name, type)` pairs parsed from a prototype string.
///
/// Conservative tokenizer only: the text inside the outermost
/// parentheses (first `(` to its matching `)`, by depth counting) is
/// split on top-level commas (commas nested in `()`/`[]`/`{}` do not
/// split); each piece yields the last identifier token as the name
/// and the preceding tokens joined with single spaces as the type.
/// `...` yields `("...", "")`; empty parens, a sole `void`, and a
/// prototype with no parenthesised list yield `[]`.
///
/// Limits: macros / attributes (e.g. `__attribute__((...))`) and
/// function-pointer parameters may misparse (the last identifier of
/// `int (*cb)(int)` is `int`, not `cb`); unnamed parameters likewise
/// report their type word as the name. Acceptable as labelled
/// best-effort — `signature` always carries the verbatim prototype.
fn prototype_params(prototype: &str) -> Vec<(String, String)> {
    let Some(open) = prototype.find('(') else {
        return Vec::new();
    };
    let mut depth = 0i32;
    let mut close = None;
    for (idx, ch) in prototype.char_indices().skip_while(|(idx, _)| *idx < open) {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return Vec::new();
    };
    let interior = &prototype[open + 1..close];
    let interior = interior.trim();
    if interior.is_empty() || interior == "void" {
        return Vec::new();
    }
    // Split on top-level commas only.
    let mut pieces: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut piece = String::new();
    for ch in interior.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = (depth - 1).max(0),
            ',' if depth == 0 => {
                pieces.push(std::mem::take(&mut piece));
                continue;
            }
            _ => {}
        }
        piece.push(ch);
    }
    pieces.push(piece);
    let mut params = Vec::new();
    for piece in &pieces {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        if piece == "..." {
            params.push(("...".to_string(), String::new()));
            continue;
        }
        // Tokens: identifier runs vs. symbol runs, whitespace dropped.
        let mut tokens: Vec<(String, bool)> = Vec::new();
        let mut chars = piece.chars().peekable();
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() {
                let _ = chars.next();
            } else if ch.is_ascii_alphabetic() || ch == '_' || ch == '$' {
                let mut tok = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
                        tok.push(c);
                        let _ = chars.next();
                    } else {
                        break;
                    }
                }
                tokens.push((tok, true));
            } else {
                let mut tok = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() || c.is_ascii_alphabetic() || c == '_' || c == '$' {
                        break;
                    }
                    tok.push(c);
                    let _ = chars.next();
                }
                tokens.push((tok, false));
            }
        }
        match tokens.iter().rposition(|(_, is_ident)| *is_ident) {
            Some(pos) => {
                let ty = tokens[..pos]
                    .iter()
                    .map(|(tok, _)| tok.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                params.push((tokens[pos].0.clone(), ty));
            }
            None => params.push((
                String::new(),
                tokens
                    .iter()
                    .map(|(tok, _)| tok.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
            )),
        }
    }
    params
}

fn instruction_json(ins: &crate::model::Instruction) -> Json {
    Json::Obj(vec![
        ("ea".into(), Json::UInt(ins.addr)),
        ("size".into(), Json::UInt(ins.bytes.len() as u64)),
        ("mnem".into(), Json::Str(ins.mnemonic.clone())),
        ("disasm".into(), Json::Str(ins.text())),
        ("operands".into(), Json::Str(ins.operands.clone())),
        ("bytes".into(), bytes_json(&ins.bytes)),
        (
            "target".into(),
            ins.target.map(Json::UInt).unwrap_or(Json::Null),
        ),
        (
            "rip_target".into(),
            ins.rip_target.map(Json::UInt).unwrap_or(Json::Null),
        ),
        (
            "comment".into(),
            ins.comment.clone().map(Json::Str).unwrap_or(Json::Null),
        ),
        ("kind".into(), Json::Str(format!("{:?}", ins.kind))),
    ])
}

fn segment_json(seg: &crate::model::Segment) -> Json {
    // IDA SEGPERM bits: READ=1, WRITE=2, EXEC=4. Segments here are
    // always readable.
    let perm = 1u64 + if seg.writable { 2 } else { 0 } + if seg.executable { 4 } else { 0 };
    Json::Obj(vec![
        ("ea".into(), Json::UInt(seg.addr)),
        ("end".into(), Json::UInt(seg.end())),
        ("name".into(), Json::Str(seg.name.clone())),
        ("size".into(), Json::UInt(seg.data.len() as u64)),
        ("perm".into(), Json::UInt(perm)),
        ("executable".into(), Json::Bool(seg.executable)),
        ("writable".into(), Json::Bool(seg.writable)),
        ("file_offset".into(), Json::UInt(seg.file_offset)),
    ])
}

fn opt_str_json(value: &Option<String>) -> Json {
    value.clone().map(Json::Str).unwrap_or(Json::Null)
}

fn bytes_json(bytes: &[u8]) -> Json {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Json::Obj(vec![("__b".into(), Json::Str(hex))])
}

/// Natural size of a member type name, mirroring the IDC host
/// (`u32` -> 4, `char[8]` -> 8); unknown names yield 1.
fn implied_member_size(type_name: &str) -> usize {
    if let Some(open) = type_name.rfind('[')
        && let Some(close) = type_name[open..].find(']')
        && let Ok(n) = type_name[open + 1..open + close].parse::<usize>()
    {
        return n;
    }
    match type_name {
        "u16" => 2,
        "u32" | "f32" => 4,
        "u64" | "f64" => 8,
        "tbyte" => 10,
        "u128" => 16,
        "u256" => 32,
        "u512" => 64,
        _ => 1,
    }
}

fn arg_str(args: &[Json], idx: usize) -> String {
    match args.get(idx) {
        Some(Json::Str(s)) => s.clone(),
        Some(Json::Int(v)) => v.to_string(),
        Some(Json::UInt(v)) => v.to_string(),
        Some(Json::Bool(b)) => {
            if *b {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        _ => String::new(),
    }
}

fn arg_i64(args: &[Json], idx: usize) -> i64 {
    match args.get(idx) {
        Some(Json::Int(v)) => *v,
        Some(Json::UInt(v)) => *v as i64,
        Some(Json::Float(v)) => *v as i64,
        Some(Json::Bool(b)) => i64::from(*b),
        Some(Json::Str(s)) => parse_addr_text(s).map(|v| v as i64).unwrap_or_else(|| {
            s.trim()
                .parse::<i64>()
                .unwrap_or_else(|_| s.trim().parse::<f64>().map(|f| f as i64).unwrap_or(0))
        }),
        _ => 0,
    }
}

fn arg_ea(args: &[Json], idx: usize) -> u64 {
    match args.get(idx) {
        Some(Json::UInt(v)) => *v,
        Some(Json::Int(v)) if *v >= 0 => *v as u64,
        Some(Json::Int(_)) => u64::MAX,
        _ => arg_i64(args, idx) as u64,
    }
}

fn arg_usize(args: &[Json], idx: usize) -> Option<usize> {
    match args.get(idx) {
        Some(Json::UInt(v)) => usize::try_from(*v).ok(),
        Some(Json::Int(v)) if *v >= 0 => usize::try_from(*v).ok(),
        Some(Json::Float(v)) if *v >= 0.0 && v.fract() == 0.0 => usize::try_from(*v as u64).ok(),
        _ => None,
    }
}

fn arg_bytes(args: &[Json], idx: usize) -> Vec<u8> {
    match args.get(idx) {
        Some(Json::Obj(pairs)) => pairs
            .iter()
            .find(|(k, _)| k == "__b")
            .and_then(|(_, v)| v.as_str())
            .and_then(decode_hex)
            .unwrap_or_default(),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| match item {
                Json::Int(v) => (*v & 0xFF) as u8,
                Json::UInt(v) => (*v & 0xFF) as u8,
                _ => 0,
            })
            .collect(),
        Some(Json::Str(s)) => s.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}

fn parse_addr_text(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

fn json_to_idc(value: &Json) -> IdcValue {
    match value {
        Json::Null => IdcValue::Invalid,
        Json::Bool(b) => IdcValue::Int(i64::from(*b)),
        Json::Int(v) => IdcValue::Int(*v),
        Json::UInt(v) => IdcValue::Int(*v as i64),
        Json::Float(v) => IdcValue::Float(*v),
        Json::Str(s) => IdcValue::Str(s.clone()),
        Json::Arr(items) => IdcValue::Bytes(
            items
                .iter()
                .map(|item| match item {
                    Json::Int(v) => (*v & 0xFF) as u8,
                    Json::UInt(v) => (*v & 0xFF) as u8,
                    _ => 0,
                })
                .collect(),
        ),
        Json::Obj(pairs) => match pairs.iter().find(|(k, _)| k == "__b") {
            Some((_, Json::Str(hex))) => decode_hex(hex)
                .map(IdcValue::Bytes)
                .unwrap_or(IdcValue::Invalid),
            _ => IdcValue::Invalid,
        },
    }
}

fn idc_to_json(value: &IdcValue) -> Json {
    match value {
        IdcValue::Int(v) if *v >= 0 => Json::UInt(*v as u64),
        IdcValue::Int(v) => Json::Int(*v),
        IdcValue::Float(v) => Json::Float(*v),
        IdcValue::Str(s) => Json::Str(s.clone()),
        IdcValue::Bytes(b) => bytes_json(b),
        IdcValue::Invalid => Json::Null,
    }
}
