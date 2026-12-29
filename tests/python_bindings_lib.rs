//! Integration tests for the `--python` IDA-Python bindings mode.
//!
//! Each test writes a small Python script to a temp dir and runs
//! the real binary (`--python SCRIPT --file examples/wasm/add.wasm`).
//! Tests skip (like `tests/idc_cli.rs`) when the binary or a
//! `python3` interpreter is unavailable.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin_path() -> PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return PathBuf::from(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation_craft") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    if let Some(deps) = exe.parent()
        && let Some(profile) = deps.parent()
    {
        return profile.join("decompilation-craft");
    }
    exe
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn python3_available() -> bool {
    Command::new("python3")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// `None` when the test should skip: no binary, or no python3.
fn run_python(script: &Path, extra: &[&str]) -> Option<Output> {
    let bin = bin_path();
    let exe = std::env::current_exe().ok();
    if !bin.exists() || exe.as_deref() == Some(bin.as_path()) {
        eprintln!(
            "skipping python test: binary not found at {}",
            bin.display()
        );
        return None;
    }
    if !python3_available() {
        eprintln!("skipping python test: python3 not available");
        return None;
    }
    let wasm = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/wasm/add.wasm");
    let mut cmd = Command::new(&bin);
    cmd.arg("--python")
        .arg(script)
        .arg("--file")
        .arg(&wasm)
        .args(extra);
    match cmd.output() {
        Ok(out) => Some(out),
        Err(e) => {
            eprintln!("skipping python test: cannot run {}: {e}", bin.display());
            None
        }
    }
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let script = dir.join(name);
    fs::write(&script, body).expect("write temp python script");
    script
}

const SMOKE_SCRIPT: &str = r#"
import idaapi
import idautils
import ida_hexrays
import ida_bytes

funcs = list(idautils.Functions())
print("FUNCS", [hex(f) for f in funcs])
names = [idaapi.get_func_name(f) for f in funcs]
print("NAMES", names)
assert "add" in names, names

text = str(ida_hexrays.decompile(funcs[0]))
print("DECOMP-START")
print(text)
print("DECOMP-END")
assert "add" in text, text

# The wasm loader exposes only the code segment (the function body
# at funcs[0]: local.get 0; local.get 1; i32.add; end), so search
# for the body bytes rather than the file header.
found = ida_bytes.find_binary(idaapi.get_min_ea(), idaapi.BADADDR, b"\x20\x00\x20\x01j\x0b")
print("FINDBIN", hex(found))
assert found == funcs[0] + 1, hex(found)

heads = list(idautils.Heads())
print("HEADS", len(heads))
print("MNEM", idaapi.print_insn_mnem(funcs[0]))
print("ITEMSIZE", idaapi.get_item_size(funcs[0]))
print("DISASM", idaapi.generate_disasm_line(funcs[0]))
seg = idaapi.get_segment(funcs[0])
print("SEG", seg.name if seg else None)
print("MINMAX", hex(idaapi.get_min_ea()), hex(idaapi.get_max_ea()))
func = idaapi.get_func(funcs[0])
print("FUNC", func.start_ea == funcs[0], func.end_ea > func.start_ea)
print("SMOKE_OK")
"#;

#[test]
fn python_idaapi_smoke_on_wasm() {
    let dir = common::unique_temp_dir("smoke");
    let script = write_script(&dir, "smoke.py", SMOKE_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("SMOKE_OK"), "missing SMOKE_OK:\n{s}");
    assert!(s.contains("add"), "missing add:\n{s}");
    assert!(s.contains("DECOMP-START"), "missing decompile output:\n{s}");
    assert!(s.contains("FINDBIN"), "missing find_binary:\n{s}");
}

const IDC_SCRIPT: &str = r#"
import idautils
import idc

funcs = list(idautils.Functions())
assert funcs, "no functions"
ea = funcs[0]
print("FUNCNAME", idc.GetFunctionName(ea))
assert idc.GetFunctionName(ea) == "add"
nxt = idc.NextHead(ea)
print("NEXTHEAD", hex(nxt) if nxt != idc.BADADDR else "BADADDR")
assert nxt != idc.BADADDR and nxt > ea
print("MNEM", idc.GetMnem(ea))
print("ITEMSIZE", idc.GetItemSize(ea))
print("MINMAX", hex(idc.MinEA()), hex(idc.MaxEA()))
print("SEGNAME", idc.SegName(ea))
idc.printf("PRINTF %s %d\n", "ok", 7)
print("IDC_OK")
"#;

#[test]
fn python_idc_legacy_module_smoke() {
    let dir = common::unique_temp_dir("idc-legacy");
    let script = write_script(&dir, "legacy.py", IDC_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("FUNCNAME add"), "missing FUNCNAME add:\n{s}");
    assert!(s.contains("NEXTHEAD"), "missing NEXTHEAD:\n{s}");
    assert!(s.contains("IDC_OK"), "missing IDC_OK:\n{s}");
    assert!(s.contains("PRINTF ok 7"), "missing printf output:\n{s}");
}

const DEMANGLE_SCRIPT: &str = r#"
import idc

assert idc.Demangle("_Z3fooi") == "foo(int)"
assert idc.Demangle("?bar@@YAHH@Z") == "int __cdecl bar(int)"
assert idc.Demangle("plain_name") == "plain_name"
print("DEMANGLE_OK")
"#;

#[test]
fn python_idc_demangle_uses_host_demangler() {
    let dir = common::unique_temp_dir("idc-demangle");
    let script = write_script(&dir, "demangle.py", DEMANGLE_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("DEMANGLE_OK"), "missing DEMANGLE_OK:\n{s}");
}

const RENAME_SCRIPT: &str = r#"
import idaapi
import idautils

funcs = list(idautils.Functions())
assert funcs
ea = funcs[0]
ok = idaapi.set_name(ea, "renamed_add")
print("RENAMED", ok, idaapi.get_name(ea))
assert idaapi.get_name(ea) == "renamed_add"
print("RENAME_OK")
"#;

const CHECK_RENAME_SCRIPT: &str = r#"
import idc

ea = idc.LocByName("renamed_add")
print("LOC", hex(ea) if ea != idc.BADADDR else "BADADDR")
assert ea != idc.BADADDR
print("CHECK_RENAME_OK")
"#;

#[test]
fn python_rename_persists_in_saved_project() {
    let dir = common::unique_temp_dir("rename");
    let script = write_script(&dir, "rename.py", RENAME_SCRIPT);
    let project = dir.join("renamed.dcproj");
    let project_s = project.to_str().expect("utf8 project path");
    let out = run_python(&script, &["--save-project", project_s]);
    let Some(out) = out else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "rename run failed {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("RENAME_OK"), "missing RENAME_OK:\n{s}");
    let saved = fs::read_to_string(&project)
        .unwrap_or_else(|err| panic!("saved project unreadable: {err}"));
    assert!(
        saved.contains("renamed_add"),
        "saved project missing renamed_add:\n{saved}"
    );

    // Second run loads the saved .dcproj and resolves the new name.
    let check = write_script(&dir, "check.py", CHECK_RENAME_SCRIPT);
    let bin = bin_path();
    let out2 = Command::new(&bin)
        .arg("--python")
        .arg(&check)
        .arg("--file")
        .arg(&project)
        .output();
    let _ = fs::remove_dir_all(&dir);
    let out2 = match out2 {
        Ok(o) => o,
        Err(err) => panic!("second run failed to spawn: {err}"),
    };
    let s2 = stdout(&out2);
    let e2 = stderr(&out2);
    assert!(
        out2.status.success(),
        "check run failed {:?}\nstdout:\n{s2}\nstderr:\n{e2}",
        out2.status
    );
    assert!(
        s2.contains("CHECK_RENAME_OK"),
        "missing CHECK_RENAME_OK:\n{s2}"
    );
}

const UNSUPPORTED_SCRIPT: &str = r#"
import idaapi

try:
    idaapi.this_symbol_does_not_exist_xyz
    print("BAD_NO_RAISE_ATTR")
except NotImplementedError as exc:
    print("LOUD_ATTR_OK")

print("UNSUPPORTED_OK")
"#;

#[test]
fn python_unsupported_calls_raise_notimplemented() {
    let dir = common::unique_temp_dir("unsupported");
    let script = write_script(&dir, "unsupported.py", UNSUPPORTED_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "script should catch the raises, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("LOUD_ATTR_OK"), "missing LOUD_ATTR_OK:\n{s}");
    assert!(s.contains("UNSUPPORTED_OK"), "missing UNSUPPORTED_OK:\n{s}");
}

const IDAUTILS_SCRIPT: &str = r#"
import idaapi
import idautils

# inf attributes / MinEA / MaxEA agree with each other.
mn = idaapi.get_min_ea()
mx = idaapi.get_max_ea()
assert mn <= mx, (mn, mx)
assert idaapi.get_inf_attr(idaapi.INF_MIN_EA) == mn
assert idaapi.get_inf_attr(idaapi.INF_MAX_EA) == mx
assert idaapi.MinEA() == mn and idaapi.MaxEA() == mx
assert idaapi.inf_get_min_ea() == mn and idaapi.inf_get_max_ea() == mx

funcs = list(idautils.Functions())
assert funcs, "no functions"
ea = funcs[0]
assert idaapi.get_name(ea) == "add", idaapi.get_name(ea)
assert idaapi.get_func_name(ea) == "add"
func = idaapi.get_func(ea)
assert func is not None and func.start_ea == ea and func.end_ea > ea

heads = list(idautils.Heads())
# The wasm loader addresses the function at its body offset (the
# locals-count byte); its first instruction is at ea + 1, and
# heads are instruction addresses in this model.
assert heads and heads == sorted(heads) and all(h >= ea for h in heads), heads[:5]
func_items = list(idautils.FuncItems(ea))
assert func_items and func_items[0] in heads
assert all(ea <= h < func.end_ea for h in func_items)

names = list(idautils.Names())
assert (ea, "add") in names, names

segs = list(idautils.Segs())
assert segs, "no segments"
assert [s.start_ea for s in idautils.Segments()] == segs
entries = list(idautils.Entries())
for index, entry_ea, _name in entries:
    assert isinstance(index, int) and isinstance(entry_ea, int)

# Xrefs family: typed iterables (a self-contained fixture may
# legitimately have no xrefs to its first function).
xrefs_to = list(idautils.XrefsTo(ea))
xrefs_from = list(idautils.XrefsFrom(ea))
for xref in xrefs_to + xrefs_from:
    assert isinstance(xref.frm, int) and isinstance(xref.to, int)
    assert isinstance(xref.type, int) and isinstance(xref.iscode, bool)
for addr in (
    list(idautils.CodeRefsTo(ea)) + list(idautils.CodeRefsFrom(ea))
    + list(idautils.DataRefsTo(ea)) + list(idautils.DataRefsFrom(ea))
):
    assert isinstance(addr, int)
assert len(list(idautils.XrefsTo(ea, idautils.XREF_CODE))) <= len(xrefs_to)
assert len(list(idautils.XrefsTo(ea, idautils.XREF_DATA))) <= len(xrefs_to)

strings = list(idautils.Strings())
for item in strings:
    assert isinstance(item.ea, int) and isinstance(item.length, int)
    assert isinstance(item.text, (bytes, bytearray))
    str(item)

print("XREFS", len(xrefs_to), len(xrefs_from), "STRINGS", len(strings))
print("IDAUTILS_OK")
"#;

#[test]
fn python_idautils_inf_xrefs_strings_on_wasm() {
    let dir = common::unique_temp_dir("idautilds-extra");
    let script = write_script(&dir, "idautilds_extra.py", IDAUTILS_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("XREFS"), "missing XREFS line:\n{s}");
    assert!(s.contains("IDAUTILS_OK"), "missing IDAUTILS_OK:\n{s}");
}

#[test]
fn python_script_failure_exits_3() {
    let dir = common::unique_temp_dir("failure");
    let script = write_script(&dir, "boom.py", "raise ValueError('boom')\n");
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let e = stderr(&out);
    assert_eq!(
        out.status.code(),
        Some(3),
        "expected exit 3 like --idc on script failure, got {:?}\nstdout:\n{}\nstderr:\n{e}",
        out.status,
        stdout(&out)
    );
    assert!(e.contains("boom"), "stderr missing traceback:\n{e}");
}

const SURFACES_SCRIPT: &str = r#"
import idaapi
import idautils
import ida_pro
import ida_nalt
import ida_segment
import ida_xref
import ida_typeinf

# ida_pro containers over plain lists/strings/bytes.
v = ida_pro.qvector([1, 2])
v.push_back(3)
assert v.size() == 3 and v.front() == 1 and v.back() == 3 and v.at(1) == 2
assert v.pop_back() == 3 and not v.empty()
plain = []
ida_pro.qvector_push_back(plain, 9)
assert ida_pro.qvector_at(plain, 0) == 9 and ida_pro.qvector_size(plain) == 1
ida_pro.qvector_clear(plain)
assert ida_pro.qvector_empty(plain)
assert ida_pro.qstring("ab").append("c") == "abc"
assert ida_pro.qbytes(b"a").push_back(98) == b"ab"

# ida_nalt imports: one synthesised unnamed module over the flat
# host import list (the wasm fixture may legitimately have none).
qty = ida_nalt.get_import_module_qty()
assert qty in (0, 1), qty
seen = []
def collect(module_name, ordinal, ea, name):
    seen.append((module_name, ordinal, ea, name))
ok = ida_nalt.enum_import_names(0, collect)
if qty:
    assert ok and seen and seen[0][0] == "" and seen[0][1] == 1, seen
    assert ida_nalt.get_import_module_name(0) == ""
    stopped = []
    def stop_one(module_name, ordinal, ea, name):
        stopped.append(name)
        return False
    assert ida_nalt.enum_import_names(0, stop_one) == True
    assert len(stopped) == 1, stopped
else:
    assert not ok and seen == [], (ok, seen)
assert ida_nalt.get_import_module_name(99) is None
print("IMPORTS", qty, len(seen))

# Segments: by-index selector, rename, add (overlap rejected).
segs = list(idautils.Segments())
assert segs, "no segments"
first = idaapi.get_segm_by_sel(0)
assert first is not None and first.start_ea == segs[0].start_ea
assert ida_segment.get_segm_by_sel(0).start_ea == segs[0].start_ea
assert idaapi.get_segm_by_sel(9999) is None
ea = segs[0].start_ea
assert idaapi.set_segm_name(ea, "renamed_seg") == True
assert idaapi.get_segm_name(ea) == "renamed_seg"
assert idaapi.add_segm(ea, ea + 16, "overlap") == False
base = idaapi.get_max_ea() + 0x1000
assert idaapi.add_segm(base, base + 0x10, "added_seg", idaapi.SEGPERM_EXEC) == True
added = idaapi.get_segment(base)
assert added is not None and added.name == "added_seg" and added.executable

# add_cref/del_cref: recorded extra refs merge into every walk.
funcs = list(idautils.Functions())
assert funcs, "no functions"
frm = funcs[0]
assert frm not in list(idautils.CodeRefsTo(frm))
assert idaapi.add_cref(frm, frm, idaapi.fl_F) == True
assert frm in list(idautils.CodeRefsTo(frm))
assert idaapi.get_first_cref_to(frm) == frm
assert ida_xref.add_cref(frm, frm, idaapi.fl_F) == True
assert len([x for x in idautils.XrefsTo(frm) if x.frm == frm and x.to == frm]) == 1
assert idaapi.del_cref(frm, frm, idaapi.fl_F) == True
assert frm not in list(idautils.CodeRefsTo(frm))
assert idaapi.del_cref(frm, frm, idaapi.fl_F) == False
assert idaapi.add_cref(frm, frm, idaapi.fl_F) == True

# ida_typeinf subset.
t = ida_typeinf.tinfo_t("int")
assert not t.is_unknown() and t.get_size() == 4 and str(t) == "int"
assert ida_typeinf.tinfo_t("NoSuchTypeZZZ").is_unknown()
decl, consumed = ida_typeinf.parse_decl("char buf[16]")
assert decl.is_array() and decl.get_size() == 16 and consumed == 12, (decl, consumed)
decl, _consumed = ida_typeinf.parse_decl("int *p")
assert decl.is_ptr() and decl.get_size() == 8
decl, _consumed = ida_typeinf.parse_decl("Point *pt")
assert decl.is_ptr() and decl.get_size() == 8
assert ida_typeinf.parse_decl("int f(int)") == -1
assert ida_typeinf.get_tinfo(frm) is None
try:
    ida_typeinf.apply_tinfo(frm, t, 0)
    raise AssertionError("apply_tinfo should raise")
except NotImplementedError:
    pass
print("SURFACES_OK")
"#;

const SURFACES_RELOAD_SCRIPT: &str = r#"
import ida_segment
import idautils

funcs = list(idautils.Functions())
assert funcs
frm = funcs[0]
assert frm in list(idautils.CodeRefsTo(frm)), "extra xref not persisted"
assert ida_segment.get_segm_by_name("renamed_seg") is not None
assert ida_segment.get_segm_by_name("added_seg") is not None
print("RELOAD_OK")
"#;

#[test]
fn python_ida_surfaces_on_wasm() {
    let dir = common::unique_temp_dir("surfaces");
    let script = write_script(&dir, "surfaces.py", SURFACES_SCRIPT);
    let project = dir.join("surfaces.dcproj");
    let project_s = project.to_str().expect("utf8 project path");
    let out = run_python(&script, &["--save-project", project_s]);
    let Some(out) = out else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "surfaces run failed {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("SURFACES_OK"), "missing SURFACES_OK:\n{s}");
    assert!(s.contains("IMPORTS"), "missing IMPORTS line:\n{s}");

    // Saved project carries the extra xref and both segment
    // renames/additions into a second run.
    let check = write_script(&dir, "surfaces_check.py", SURFACES_RELOAD_SCRIPT);
    let bin = bin_path();
    let out2 = Command::new(&bin)
        .arg("--python")
        .arg(&check)
        .arg("--file")
        .arg(&project)
        .output();
    let _ = fs::remove_dir_all(&dir);
    let out2 = match out2 {
        Ok(o) => o,
        Err(err) => panic!("second run failed to spawn: {err}"),
    };
    let s2 = stdout(&out2);
    let e2 = stderr(&out2);
    assert!(
        out2.status.success(),
        "reload run failed {:?}\nstdout:\n{s2}\nstderr:\n{e2}",
        out2.status
    );
    assert!(s2.contains("RELOAD_OK"), "missing RELOAD_OK:\n{s2}");
}

const DEBUG_LOCALS_SCRIPT: &str = r#"
from ghidra import currentProgram

fm = currentProgram.getFunctionManager()
funcs = list(fm.getFunctions())
assert len(funcs) == 1, funcs
locals_ = [v.getName() for v in funcs[0].getLocalVariables()]
print("LOCALS", locals_)
assert "input_len" in locals_, locals_
assert "buf_ptr" in locals_, locals_

containing = fm.getFunctionContaining(funcs[0].getEntryPoint())
assert containing is not None
at_locals = [v.getName() for v in containing.getLocalVariables()]
print("AT_LOCALS", at_locals)
assert at_locals == locals_, at_locals
print("DEBUG_LOCALS_OK")
"#;

#[test]
fn python_ghidra_function_debug_locals() {
    use decompilation_craft::model::{Database, Function, InstrKind, Instruction, Segment};
    use decompilation_craft::project::{ProjectState, save};

    let dir = common::unique_temp_dir("ghidra-locals");
    // A saved project is how stored (DWARF-origin) debug locals reach
    // the broker without a DWARF fixture: `save` writes them as
    // `debuglocal` lines and `load` restores them verbatim.
    let mut ret = Instruction::new(0x401_002, vec![0xC3], "ret", "");
    ret.kind = InstrKind::Ret;
    let mut db = Database::new("ghidra-locals", "x86-64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.entry = 0x401_000;
    db.segments = vec![Segment {
        name: ".text".to_string(),
        addr: 0x401_000,
        data: vec![0x31, 0xC0, 0xC3],
        file_offset: 0x1000,
        executable: true,
        writable: false,
    }];
    db.functions = vec![Function {
        addr: 0x401_000,
        end: 0x401_003,
        name: "locals_fn".to_string(),
        instructions: vec![
            Instruction::new(0x401_000, vec![0x31, 0xC0], "xor", "eax, eax"),
            ret,
        ],
        pseudo: Vec::new(),
        prototype: "int locals_fn(void)".to_string(),
        debug_locals: vec!["input_len".to_string(), "buf_ptr".to_string()],
        library: None,
    }];
    let project = dir.join("locals.dcproj");
    fs::write(&project, save(&db, &ProjectState::default())).expect("write project");

    let script = write_script(&dir, "locals.py", DEBUG_LOCALS_SCRIPT);
    let bin = bin_path();
    if !bin.exists() || !python3_available() {
        eprintln!("skipping python test: binary/python3 unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    let out = Command::new(&bin)
        .arg("--python")
        .arg(&script)
        .arg("--file")
        .arg(&project)
        .output();
    let _ = fs::remove_dir_all(&dir);
    let out = match out {
        Ok(o) => o,
        Err(err) => panic!("debug-locals run failed to spawn: {err}"),
    };
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "debug-locals run failed {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("LOCALS"), "missing LOCALS line:\n{s}");
    assert!(s.contains("input_len"), "missing input_len:\n{s}");
    assert!(s.contains("buf_ptr"), "missing buf_ptr:\n{s}");
    assert!(
        s.contains("DEBUG_LOCALS_OK"),
        "missing DEBUG_LOCALS_OK:\n{s}"
    );
}

const GHIDRA_SURFACE_SCRIPT: &str = r#"
from ghidra import DataType, FlatProgramAPI, GhidraScript, currentProgram
from ghidra.program.flatapi import FlatProgramAPI as FlatProgramAPIReexport

assert FlatProgramAPIReexport is FlatProgramAPI

fm = currentProgram.getFunctionManager()
funcs = fm.getFunctions()
assert len(funcs) == 2, funcs
add = [f for f in funcs if f.getName() == "add"][0]

# Typed Parameter/DataType view; debug locals stay untyped (None).
params = add.getParameters()
assert len(params) == 4, params
p_param, a_param, buf_param, ellipsis = params
assert p_param.getName() == "p" and p_param.getIndex() == 0
assert p_param.getType() == "Point"
p_type = p_param.getDataType()
assert isinstance(p_type, DataType), p_type
assert p_type.getName() == "Point" and p_type.getLength() == 8, p_type
assert [m["name"] for m in p_type.getComponents()] == ["x", "y"]
assert a_param.getDataType().getName() == "int"
assert a_param.getDataType().getLength() == 4
assert buf_param.getType() == "char *"
assert buf_param.getDataType().getName() == "char *"
assert buf_param.getDataType().getLength() == 8
assert ellipsis.getName() == "..." and ellipsis.getDataType() is None
locals_ = add.getLocalVariables()
assert [v.getName() for v in locals_] == ["input_len", "buf_ptr"]
assert all(v.getDataType() is None for v in locals_)

# SymbolTable: getAllSymbols/getSymbols(name)/type classification.
st = currentProgram.getSymbolTable()
all_symbols = st.getAllSymbols()
assert sorted(s.getName() for s in all_symbols) == [
    "add", "counter", "helper", "strlen"
], all_symbols
assert [s.getName() for s in st.getSymbols("add")] == ["add"]
assert st.getSymbols("add")[0].getSymbolType() == "function"
assert st.getSymbols("missing") == []
assert st.getSymbol("strlen").getSymbolType() == "import"
assert st.getSymbol("counter").getSymbolType() == "data"
assert st.getPrimarySymbol(add.getEntryPoint()).getName() == "add"

# References and external locations/imports.
rm = currentProgram.getReferenceManager()
refs = rm.getReferencesTo(0x401010)
assert refs and refs[0].getType() == "CALL" and refs[0].isCode()
assert refs[0].getFromAddress() == add.getEntryPoint()
from_refs = rm.getReferencesFrom(0x401000)
assert any(r.getToAddress() == 0x401010 for r in from_refs)
em = currentProgram.getExternalManager()
assert sorted(loc.getName() for loc in em.getExternalLocations()) == [
    "puts", "strlen"
]
assert [loc.getName() for loc in em.getExternalLocations("strlen")] == ["strlen"]
assert em.getExternalLocations("strlen")[0].getAddress() == 0x401030
assert em.getExternalLibraries() == []
assert em.getExternalLibrary("glibc") is None

# FlatProgramAPI/GhidraScript helpers over existing managers.
flat = FlatProgramAPI(currentProgram)
assert flat.getFunctionContaining(0x401001).getName() == "add"
assert flat.getFunctionAt(0x401010).getName() == "helper"
assert [f.getName() for f in flat.getFunctions()] == ["add", "helper"]
assert [t.getName() for t in flat.getDataTypes()] == ["Point"]
assert flat.getDataType("Point").getLength() == 8
assert flat.getSymbol("add").getName() == "add"
assert [s.getName() for s in flat.getSymbols("add")] == ["add"]
assert any(s.getName() == "helper" for s in flat.getAllSymbols())
assert flat.getPrimarySymbol(0x401010).getName() == "helper"
assert flat.getReferencesTo(0x401010)[0].getType() == "CALL"
assert flat.getReferencesFrom(0x401000)[0].getToAddress() == 0x401010
assert flat.getExternalLocations("puts")[0].getName() == "puts"
assert flat.getBlock(".text").getName() == ".text"
assert flat.getByte(0x401000) == 0xE8
fill = bytearray(3)
assert flat.getBytes(0x401000, fill) == 3
assert bytes(fill) == bytes([0xE8, 0x0B, 0x00]), fill
assert flat.getBytes(0x401000, 2) == b"\xe8\x0b"

script = GhidraScript(currentProgram)
assert script.getFunctionContaining(0x401001).getName() == "add"
assert script.getFunctionAt(0x401010).getName() == "helper"
assert [t.getName() for t in script.getDataTypes()] == ["Point"]
assert script.getDataType("Point").getLength() == 8
assert script.getSymbols("add")[0].getSymbolType() == "function"
assert script.getReferencesTo(0x401010)[0].getType() == "CALL"
assert script.getReferencesFrom(0x401000)[0].getToAddress() == 0x401010
assert script.getExternalLocations("strlen")[0].getName() == "strlen"
assert script.getBlock(".text").getName() == ".text"
assert script.getByte(0x401000) == 0xE8
script_fill = bytearray(2)
assert script.getBytes(0x401000, script_fill) == 2
assert bytes(script_fill) == b"\xe8\x0b"

# idc-backed mutators: function rename, comments, labels.
assert add.setName("renamed_add") is True
assert add.getName() == "renamed_add"
assert any(f.getName() == "renamed_add" for f in fm.getFunctions())
assert st.getSymbol("renamed_add").getSymbolType() == "function"
assert st.getSymbol("add") is None

listing = currentProgram.getListing()
assert listing.setComment(0x401005, "ret comment") is True
ins = listing.getInstructionAt(0x401005)
assert ins.getComment() == "ret comment"
assert ins.setComment("updated comment") is True
assert ins.getComment() == "updated comment"
assert listing.getInstructionAt(0x401005).getComment() == "updated comment"
assert currentProgram.setComment(0x401000, "entry comment") is True
assert listing.getInstructionAt(0x401000).getComment() == "entry comment"
assert flat.setPlateComment(0x401000, "plate") is True
assert listing.getInstructionAt(0x401000).getComment() == "plate"
assert flat.setPreComment(0x401000, "pre") is True
assert flat.setPostComment(0x401000, "post") is True
assert script.setEOLComment(0x401005, "eol") is True
assert listing.getInstructionAt(0x401005).getComment() == "eol"

label = flat.createLabel(0x401020, "renamed_counter")
assert label is not None and label.getName() == "renamed_counter", label
assert label.getAddress() == 0x401020
assert st.getSymbol("renamed_counter").getSymbolType() == "data"
script_label = script.createLabel(0x401024, "script_label")
assert script_label is not None and script_label.getName() == "script_label"
for target in (flat, script):
    try:
        target.removeLabel(0x401020, "renamed_counter")
        raise AssertionError("removeLabel should raise NotImplementedError")
    except NotImplementedError:
        pass
print("GHIDRA_SURFACE_OK")
"#;

#[test]
fn python_ghidra_surface_on_saved_project() {
    use decompilation_craft::model::{
        Database, Function, Import, InstrKind, Instruction, LocalType, Segment,
    };
    use decompilation_craft::project::{ProjectState, save};

    let dir = common::unique_temp_dir("ghidra-surface");
    let mut call_ins = Instruction::new(
        0x401_000,
        vec![0xE8, 0x0B, 0x00, 0x00, 0x00],
        "call",
        "helper",
    );
    call_ins.kind = InstrKind::Call;
    call_ins.target = Some(0x401_010);
    let mut ret_add = Instruction::new(0x401_005, vec![0xC3], "ret", "");
    ret_add.kind = InstrKind::Ret;
    let mut ret_helper = Instruction::new(0x401_010, vec![0xC3], "ret", "");
    ret_helper.kind = InstrKind::Ret;

    let mut text = vec![0u8; 0x40];
    text[..6].copy_from_slice(&[0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3]);

    let mut db = Database::new("ghidra-surface", "x86-64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.entry = 0x401_000;
    db.segments = vec![Segment {
        name: ".text".to_string(),
        addr: 0x401_000,
        data: text,
        file_offset: 0x1000,
        executable: true,
        writable: false,
    }];
    db.functions = vec![
        Function {
            addr: 0x401_000,
            end: 0x401_006,
            name: "add".to_string(),
            instructions: vec![call_ins, ret_add],
            pseudo: Vec::new(),
            prototype: "int add(Point p, int a, char *buf, ...)".to_string(),
            debug_locals: vec!["input_len".to_string(), "buf_ptr".to_string()],
            library: None,
        },
        Function {
            addr: 0x401_010,
            end: 0x401_011,
            name: "helper".to_string(),
            instructions: vec![ret_helper],
            pseudo: Vec::new(),
            prototype: "int helper(void)".to_string(),
            debug_locals: Vec::new(),
            library: None,
        },
    ];
    db.local_types = vec![LocalType {
        name: "Point".to_string(),
        size: 8,
        fields: vec![
            ("u32".to_string(), "x".to_string(), 0),
            ("u32".to_string(), "y".to_string(), 4),
        ],
    }];
    db.imports = vec![
        Import {
            name: "puts".to_string(),
            addr: None,
        },
        Import {
            name: "strlen".to_string(),
            addr: Some(0x401_030),
        },
    ];
    db.data_symbols = vec![(0x401_020, "counter".to_string())];

    let project = dir.join("surface.dcproj");
    fs::write(&project, save(&db, &ProjectState::default())).expect("write project");
    let script = write_script(&dir, "surface.py", GHIDRA_SURFACE_SCRIPT);
    let bin = bin_path();
    if !bin.exists() || !python3_available() {
        eprintln!("skipping python test: binary/python3 unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    let out = Command::new(&bin)
        .arg("--python")
        .arg(&script)
        .arg("--file")
        .arg(&project)
        .output();
    let _ = fs::remove_dir_all(&dir);
    let out = match out {
        Ok(o) => o,
        Err(err) => panic!("ghidra-surface run failed to spawn: {err}"),
    };
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "ghidra-surface run failed {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(
        s.contains("GHIDRA_SURFACE_OK"),
        "missing GHIDRA_SURFACE_OK:\n{s}"
    );
}

const ADDFUNC_SCRIPT: &str = r#"
import idaapi
import ida_funcs
import idautils

funcs = list(idautils.Functions())
assert funcs, "no functions"
ea = funcs[0]
orig = idaapi.get_func(ea)
assert orig is not None and orig.start_ea == ea and orig.end_ea > ea, orig

# add_func at an existing function start deduplicates and returns
# its func_t (looked up afresh through the broker).
func = idaapi.add_func(ea)
assert func is not None and isinstance(func, idaapi.func_t), func
assert func.start_ea == ea and func.end_ea == orig.end_ea, func

# add_func at an interior head splits the donor function; the
# wasm fixture's first instruction is the head after ea.
interior = idaapi.next_head(ea)
assert interior != idaapi.BADADDR and ea < interior < orig.end_ea, hex(interior)
split = ida_funcs.add_func(interior)
assert split is not None and split.start_ea == interior, split
assert split.end_ea == orig.end_ea, split
assert idaapi.get_func(interior).start_ea == interior
assert ida_funcs.get_func_start(interior) == interior

# An explicit end resizes the (deduplicated) function.
resized = ida_funcs.add_func(interior, interior + 1)
assert resized is not None and resized.end_ea == interior + 1, resized

# create_func is the same entry point, in both modules.
alias = idaapi.create_func(interior)
assert alias is not None and alias.start_ea == interior, alias
assert ida_funcs.create_func(interior).start_ea == interior

# Failures return None: outside every segment, end <= ea.
outside = idaapi.get_max_ea() + 0x10000
assert idaapi.add_func(outside) is None
assert ida_funcs.add_func(outside) is None
assert idaapi.add_func(interior, interior) is None

# del_func removes the function containing ea, exactly once.
assert ida_funcs.del_func(interior) == True
assert idaapi.get_func(interior) is None
assert idaapi.del_func(interior) == False
assert ida_funcs.del_func(outside) == False

print("ADDFUNC_OK")
"#;

#[test]
fn python_add_func_create_func_del_func_on_wasm() {
    let dir = common::unique_temp_dir("addfunc");
    let script = write_script(&dir, "addfunc.py", ADDFUNC_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "add_func run failed {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("ADDFUNC_OK"), "missing ADDFUNC_OK:\n{s}");
}

#[test]
fn broker_rejects_oversized_lines_and_malformed_hex() {
    use decompilation_craft::mcp::{Json, parse_json};
    use decompilation_craft::model::{Database, Segment};
    use decompilation_craft::python_host::{MAX_BROKER_REQUEST_BYTES, PythonHost};

    let mut db = Database::new("broker-test", "x86-64");
    db.segments.push(Segment {
        name: ".text".into(),
        addr: 0x1000,
        data: vec![0; 4],
        file_offset: 0,
        executable: true,
        writable: true,
    });
    let mut host = PythonHost::new(db);
    let oversized = format!("{}", "x".repeat(MAX_BROKER_REQUEST_BYTES + 1));
    let err = host.handle_line(&oversized).expect_err("oversized line");
    assert!(err.contains("exceeds"), "{err}");

    let req = |id: u64, verb: &str, args: &str| {
        format!("{{\"id\":{id},\"verb\":\"{verb}\",\"args\":{args}}}")
    };
    let reply = |host: &mut PythonHost, line: &str| -> Json {
        parse_json(&host.handle_line(line).expect("broker reply")).expect("valid JSON")
    };
    let ok = reply(
        &mut host,
        &req(1, "patch_bytes", "[4096,{\"__b\":\"9090\"}]"),
    );
    assert_eq!(ok.get("result"), Some(&Json::Bool(true)), "{ok}");

    for bad_hex in ["\"909\"", "\"90ZZ\""] {
        let bad = reply(
            &mut host,
            &req(2, "patch_bytes", &format!("[4096,{{\"__b\":{bad_hex}}}]")),
        );
        assert_eq!(bad.get("result"), Some(&Json::Bool(false)), "{bad}");
    }
    let bytes = reply(&mut host, &req(3, "read_bytes", "[4096,4]"));
    assert_eq!(
        bytes
            .get("result")
            .and_then(|r| r.get("data"))
            .and_then(|d| d.get("__b"))
            .and_then(Json::as_str),
        Some("90900000"),
        "malformed hex must not patch: {bytes}"
    );

    let unknown = reply(&mut host, &req(4, "no_such_verb", "[]"));
    assert_eq!(
        unknown.get("kind").and_then(Json::as_str),
        Some("NotImplemented"),
        "{unknown}"
    );
}

#[test]
fn pythonpath_separator_matches_platform() {
    use decompilation_craft::python_host::pythonpath_separator;
    assert_eq!(
        pythonpath_separator(),
        if cfg!(windows) { ';' } else { ':' }
    );
}

#[test]
fn dc_broker_caps_reply_line_length() {
    if !python3_available() {
        return;
    }
    let python_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("python");
    let check = r#"
import dc_broker
dc_broker.os.read = lambda fd, n: b"x" * n
b = dc_broker.Broker()
try:
    b._readline()
    raise AssertionError("expected DcError")
except dc_broker.DcError as e:
    assert "too long" in str(e), e
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(check)
        .env("PYTHONPATH", &python_dir)
        .output()
        .expect("run python broker cap check");
    assert!(
        out.status.success(),
        "broker cap check failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

const ALL_SHIMS_DUNDER_SCRIPT: &str = r#"
import importlib
import pathlib
import idaapi

ida_dir = pathlib.Path(idaapi.__file__).resolve().parent
modules = sorted(p.stem for p in ida_dir.glob("*.py"))
expected = {
    "idaapi", "idautils", "idc", "ida_enum", "ida_loader", "ida_frame",
    "ida_auto", "ida_segregs", "ida_offset", "ida_netnode", "ida_gdl",
    "ida_graph", "ida_dbg",
}
missing = expected.difference(modules)
assert not missing, missing
for name in modules:
    mod = importlib.import_module(name)
    for dunder in ("__path__", "__wrapped__", "__pytest_wrapped__"):
        assert not hasattr(mod, dunder), (name, dunder)
    try:
        getattr(mod, "definitely_missing_shim_attr_xyz")
        raise AssertionError("%s missing attr should raise" % name)
    except NotImplementedError:
        pass
print("SHIM_COUNT", len(modules))
print("ALL_SHIMS_DUNDER_OK")
"#;

#[test]
fn python_all_shim_modules_import_and_dunder_safe() {
    let dir = common::unique_temp_dir("shim-dunder");
    let script = write_script(&dir, "dunder.py", ALL_SHIMS_DUNDER_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "shim import/dunder run failed {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(
        s.contains("ALL_SHIMS_DUNDER_OK"),
        "missing ALL_SHIMS_DUNDER_OK:\n{s}"
    );
    assert!(s.contains("SHIM_COUNT"), "missing SHIM_COUNT:\n{s}");
}

const ENUM_LOADER_SCRIPT: &str = r#"
import idaapi
import idautils
import ida_enum
import ida_loader
import ida_struct
import idc

def expect_ni(fn, *args):
    try:
        fn(*args)
    except NotImplementedError:
        return
    raise AssertionError("expected NotImplementedError from %r" % (fn,))

funcs = list(idautils.Functions())
assert funcs, "no functions"
ea = funcs[0]

# ida_loader: input path is backed by the info verb; IDB/plugin
# surfaces raise.
path = ida_loader.get_input_file_path()
assert path.endswith("add.wasm"), path
assert ida_loader.get_path(ida_loader.PATH_TYPE_CMD) == path
assert ida_loader.get_root_filename() == "add.wasm"
assert ida_loader.PATH_TYPE_CMD == 0
assert ida_loader.PATH_TYPE_IDB == 1
assert ida_loader.PATH_TYPE_ID0 == 2
expect_ni(ida_loader.get_path, ida_loader.PATH_TYPE_IDB)
expect_ni(ida_loader.get_path, ida_loader.PATH_TYPE_ID0)
expect_ni(ida_loader.get_idb_path)
expect_ni(ida_loader.load_plugin, "missing")
expect_ni(ida_loader.get_file_type_name)

# ida_enum over the IDC host's retained enum registry.
eid = ida_enum.add_enum(0, "TestColors", 0)
assert eid != ida_enum.BADENUM
assert ida_enum.get_enum("TestColors") == eid
assert ida_enum.get_enum_name(eid) == "TestColors"
assert ida_enum.get_enum_width(eid) == 4
assert ida_enum.get_enum_size(eid) == 0
assert ida_enum.add_enum_member(eid, "RED", 1) == 0
assert ida_enum.add_enum_member(eid, "GREEN", 2) == 0
assert ida_enum.add_enum_member(eid, "RED", 3) == ida_enum.ENUM_MEMBER_ERROR_NAME
assert ida_enum.add_enum_member(eid + 1000, "X", 1) == ida_enum.ENUM_MEMBER_ERROR_ENUM
assert ida_enum.get_enum_size(eid) == 2
red = ida_enum.get_enum_member_by_name("RED")
green = ida_enum.get_enum_member_by_name("GREEN")
assert red != idaapi.BADADDR and green != idaapi.BADADDR and red != green
assert ida_enum.get_enum_member_enum(red) == eid
assert ida_enum.get_enum_member_value(red) == 1
assert ida_enum.get_enum_member_value(green) == 2
assert ida_enum.get_enum_member_name(red) == "RED"
assert ida_enum.get_enum_member_bmask(red) == ida_enum.DEFMASK
assert ida_enum.get_enum_member(eid, 2) == green
assert ida_enum.get_enum_member(eid, 99) == idaapi.BADADDR
assert ida_enum.get_first_enum_member(eid) == 1
assert ida_enum.get_last_enum_member(eid) == 2
assert ida_enum.get_next_enum_member(eid, 1) == 2
assert ida_enum.get_prev_enum_member(eid, 2) == 1
assert ida_enum.get_next_enum_member(eid, 2) == idaapi.BADADDR
assert ida_enum.set_enum_width(eid, 8) == True
assert ida_enum.get_enum_width(eid) == 8
assert ida_enum.set_enum_width(eid, 3) == False
assert ida_enum.set_enum_flag(eid, 0x40) == True
assert ida_enum.get_enum_flag(eid) == 0x40
assert not ida_enum.is_bf(eid)
assert ida_enum.set_enum_cmt(eid, "colors", False) == True
assert ida_enum.get_enum_cmt(eid) == "colors"
assert ida_enum.set_enum_member_cmt(red, "red colour", False) == True
assert ida_enum.get_enum_member_cmt(red) == "red colour"
assert ida_enum.set_enum_member_name(red, "RED2") == True
assert ida_enum.get_enum_member_name(red) == "RED2"
assert ida_enum.get_enum_member_by_name("RED") == idaapi.BADADDR

bid = ida_enum.add_enum(0, "TestFlags", 0)
assert ida_enum.set_enum_bf(bid, True) == True
assert ida_enum.is_bf(bid)
assert ida_enum.add_enum_member(bid, "F_A", 1, 1) == 0
assert ida_enum.add_enum_member(bid, "F_B", 2, 2) == 0
fa = ida_enum.get_enum_member_by_name("F_A")
assert ida_enum.get_enum_member_bmask(fa) == 1
assert ida_enum.get_first_bmask(bid) == 1
assert ida_enum.get_last_bmask(bid) == 2
assert ida_enum.get_next_bmask(bid, 1) == 2
assert ida_enum.get_prev_bmask(bid, 2) == 1
assert ida_enum.get_bmask_name(bid, 1) == "F_A"
assert ida_enum.set_bmask_cmt(bid, 1, "mask a", False) == True
assert ida_enum.get_bmask_cmt(bid, 1) == "mask a"
assert ida_enum.del_enum_member(eid, 2) == True
assert ida_enum.get_enum_size(eid) == 1

# Legacy idc enum wrappers share the same host registry.
lid = idc.AddEnum(0, "LegacyEnum", 0)
assert lid != idaapi.BADADDR
assert idc.GetEnum("LegacyEnum") == lid
assert idc.AddConstEx(lid, "L_A", 7, -1) == 1
assert idc.GetConstByName("L_A") == 7
lcid = ida_enum.get_enum_member_by_name("L_A")
assert lcid != idaapi.BADADDR
assert idc.GetConstName(lcid) == "L_A"
assert idc.GetConstValue(lcid) == 7
assert idc.GetEnumName(lid) == "LegacyEnum"
assert idc.SetEnumBf(lid, 1) == 1

ida_enum.del_enum(eid)
assert ida_enum.get_enum_name(eid) == ""
assert ida_enum.get_enum("TestColors") == ida_enum.BADENUM

# idc wrappers over existing IDC host arms.
assert idc.AddBpt(ea) == 1
assert idc.GetBptQty() == 1
assert idc.GetBptEA(0) == ea
assert idc.GetBptEA(99) == idaapi.BADADDR
assert idc.DelBpt(ea) == 1
assert idc.GetBptQty() == 0
assert idc.ToggleBookmark(ea) == 1
assert idc.GetBookmarkQty() == 1
assert idc.GetBookmarkEA(0) == ea
assert idc.ToggleBookmark(ea) == 0
assert idc.GetFlags(ea) == idaapi.get_flags(ea)
sid = idc.AddStruc("PyLegacyStruct")
assert sid != idaapi.BADADDR
assert idc.GetStrucId("PyLegacyStruct") == sid
assert idc.GetStrucName(sid) == "PyLegacyStruct"
assert idc.AddStrucMember(sid, "field", 0) == 0
assert idc.GetMemberName(sid, 0) == "field"
assert idc.GetMemberSize(sid, 0) > 0
assert idc.SetMemberName(sid, 0, "renamed") == True
assert idc.GetMemberName(sid, 0) == "renamed"
assert idc.SetMemberComment(sid, 0, "hello") == True
assert idc.GetMemberComment(sid, 0) == "hello"
assert idc.DelStruc(sid) == True

# ida_struct definitions show up through idautils.Structs/StructMembers.
usid = ida_struct.add_struc("PyUtilsStruct")
assert usid != idaapi.BADADDR
assert ida_struct.add_struc_member(usid, "x", 0, ida_struct.FF_DWORD, -1, 4) == 0
entries = {name: (ordinal, sid) for ordinal, sid, name in idautils.Structs()}
assert "PyUtilsStruct" in entries, entries
ordinal_, utils_id = entries["PyUtilsStruct"]
members = list(idautils.StructMembers(utils_id))
assert (0, "x", 4) in members, members
print("ENUM_LOADER_OK")
"#;

#[test]
fn python_enum_loader_and_idc_wrappers_on_wasm() {
    let dir = common::unique_temp_dir("enum-loader");
    let script = write_script(&dir, "enum_loader.py", ENUM_LOADER_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "enum/loader run failed {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("ENUM_LOADER_OK"), "missing ENUM_LOADER_OK:\n{s}");
}

const EXTRAS_STUBS_SCRIPT: &str = r#"
import os
import idaapi
import idautils
import ida_bytes
import ida_funcs
import ida_name
import ida_frame
import ida_auto
import ida_segregs
import ida_offset
import ida_netnode
import ida_gdl
import ida_graph
import ida_dbg

funcs = list(idautils.Functions())
assert funcs
ea = funcs[0]
items = list(idautils.FuncItems(ea))
assert len(items) >= 2, items

# idaapi/ida_name/ida_funcs/ida_bytes wrappers.
assert idaapi.get_name_ea(0, "add") == ea
assert ida_name.get_name_ea(0, "add") == ea
assert ida_name.get_name_ea_simple("add") == ea
assert ida_name.get_name_ea(0, "no_such_shim_name_xyz") == idaapi.BADADDR
assert ida_funcs.get_first_func() == funcs[0]
assert idaapi.get_first_func() == funcs[0]
assert ida_bytes.get_wide_byte(ea) == idaapi.get_byte(ea)
assert ida_bytes.get_wide_word(ea) == idaapi.get_word(ea)
assert ida_bytes.get_flags(ea) == idaapi.get_flags(ea)

# idautils extras over existing broker verbs.
ins = idautils.DecodeInstruction(items[0])
assert ins is not None and ins.ea == items[0]
prev = idautils.DecodePreviousInstruction(items[1])
assert prev is not None and prev.ea == items[0]
assert idautils.XrefTypeName(idaapi.fl_F) == "Ordinary_Flow"
assert idautils.XrefTypeName(idaapi.dr_R) == "Data_Read"
assert list(idautils.CodeRefsTo(ea, 1)) == list(idautils.CodeRefsTo(ea))
list(idautils.CodeRefsTo(ea, 0))
vals = list(idautils.GetDataList(ea, 4))
assert len(vals) == 4 and all(isinstance(v, int) for v in vals), vals
base = idaapi.get_max_ea() + 0x2000
assert idaapi.add_segm(base, base + 0x10, "pydata") == True
idautils.PutDataList(base, [0x1234, 0x5678], 2)
assert list(idautils.GetDataList(base, 2, 2)) == [0x1234, 0x5678]
path = idaapi.get_input_file_path()
assert idautils.GetIdbDir() == os.path.dirname(path) + os.sep

# Explicit raising stub modules and class stubs.
checks = [
    (ida_frame.get_frame, "ida_frame.get_frame"),
    (ida_auto.auto_wait, "ida_auto.auto_wait"),
    (ida_segregs.get_segreg, "ida_segregs.get_segreg"),
    (ida_offset.get_offset, "ida_offset.get_offset"),
    (ida_netnode.netnode_exist, "ida_netnode.netnode_exist"),
    (ida_netnode.netnode, "ida_netnode.netnode"),
    (ida_gdl.gen_flow_graph, "ida_gdl.gen_flow_graph"),
    (ida_gdl.FlowChart, "ida_gdl.FlowChart"),
    (ida_graph.create_graph_viewer, "ida_graph.create_graph_viewer"),
    (ida_dbg.get_process_state, "ida_dbg.get_process_state"),
]
for fn, label in checks:
    try:
        fn()
    except NotImplementedError as exc:
        assert label in str(exc), (label, str(exc))
    else:
        raise AssertionError("expected NotImplementedError from " + label)
try:
    ida_frame.this_entry_does_not_exist
except NotImplementedError as exc:
    assert "ida_frame.this_entry_does_not_exist" in str(exc), str(exc)
else:
    raise AssertionError("missing attribute should raise NotImplementedError")
print("EXTRAS_STUBS_OK")
"#;

#[test]
fn python_extras_and_stub_modules_on_wasm() {
    let dir = common::unique_temp_dir("extras-stubs");
    let script = write_script(&dir, "extras_stubs.py", EXTRAS_STUBS_SCRIPT);
    let out = run_python(&script, &[]);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "extras/stubs run failed {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(
        s.contains("EXTRAS_STUBS_OK"),
        "missing EXTRAS_STUBS_OK:\n{s}"
    );
}
