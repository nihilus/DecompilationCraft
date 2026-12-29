//! Save/load DecompilationCraft project files (.dcproj).
//!
//! Format (line-based, UTF-8; versions differ only in the header line):
//!   DCPROJ <version>          version is a decimal u32; writer emits 3
//!
//! v1 was written with a `DCPROJ 1` header and the identical body below;
//! the loader accepts v1, v2 and v3. Any other version is rejected with
//! an `unsupported project version` error. `backend` and `breakpoint`
//! tags already existed in v1 and are unchanged in v2. v3 adds the `view`
//! and `sel` tags right after `backend` and the `bookmark` tags at the
//! end; v1/v2 files load them as `pseudocode` / no selection / no
//! bookmarks.
//!   title\t<...>
//!   path\t<...>
//!   arch\t<...>
//!   isa\t<...>
//!   format\t<...>
//!   entry\t<hex>
//!   backend\t<...>
//!   view\t<pseudocode|listing|hex|ssa>
//!   sel\t<hex_or_->
//!   pdb\t<...>
//!   debugsec\t<name>\t<hexbytes>
//!   segment\t<name>\t<addr_hex>\t<file_off_hex>\t<exec 0|1>\t<write 0|1>\t<hexbytes>
//!   import\t<addr_hex_or_->\t<name>
//!   datasym\t<addr_hex>\t<name_escaped>
//!   dispatch\t<class_escaped>\t<method_escaped>\t<slot_hex>\t<ea_hex>\t<kind>\t<is_class_0_or_1>
//!   string\t<addr_hex>\t<escaped_text>
//!   type\t<name>\t<size>
//!   field\t<type>\t<name>\t<offset>
//!   function\t<addr_hex>\t<end_hex>\t<name>\t<prototype_escaped>
//!   ins\t<addr_hex>\t<bytes_hex>\t<mnemonic>\t<operands_escaped>\t<comment_escaped>\t<target_hex_or_->\t<rip_hex_or_->\t<kind>
//!   pseudo\t<indent>\t<addr_hex_or_->\t<text_escaped>
//!   lib\t<name>\t<module>
//!   debuglocal\t<name>
//!   endfunction
//!   rename\t<original_escaped>\t<new_escaped>
//!   varrename\t<func_addr_hex>\t<original_escaped>\t<new_escaped>
//!   retype\t<func_addr_hex>\t<var_escaped>\t<type_escaped>
//!   breakpoint\t<addr_hex>
//!   bookmark\t<addr_hex>
//!   end
//!
//! Unknown tags are ignored for backward/forward tolerance.

use crate::model::{
    DataString, Database, Function, Import, InstrKind, Instruction, LocalType, PseudoLine, Segment,
};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

/// Version written by [`save`]. The loader also accepts versions 1 and
/// 2, whose bodies are identical to v3's apart from the `view`/`sel`
/// tags v3 adds after `backend` and the `bookmark` tags it adds at the
/// end.
const CURRENT_VERSION: u32 = 3;

#[derive(Clone, Debug)]
pub struct ProjectState {
    pub backend: String,
    pub renames: HashMap<String, String>,
    pub var_renames: HashMap<(u64, String), String>,
    pub retypes: HashMap<(u64, String), String>,
    pub breakpoints: BTreeSet<u64>,
    pub bookmarks: BTreeSet<u64>,
    pub active_view: String,
    pub selected_function: Option<u64>,
}

impl Default for ProjectState {
    fn default() -> Self {
        Self {
            backend: String::new(),
            renames: HashMap::new(),
            var_renames: HashMap::new(),
            retypes: HashMap::new(),
            breakpoints: BTreeSet::new(),
            bookmarks: BTreeSet::new(),
            active_view: "pseudocode".to_string(),
            selected_function: None,
        }
    }
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            _ => o.push(c),
        }
    }
    o
}
fn unesc(s: &str) -> String {
    let mut o = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => o.push('\n'),
                Some('t') => o.push('\t'),
                Some('r') => o.push('\r'),
                Some('\\') => o.push('\\'),
                Some(x) => {
                    o.push('\\');
                    o.push(x);
                }
                None => o.push('\\'),
            }
        } else {
            o.push(c);
        }
    }
    o
}
fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("")
}
fn parse_hex_bytes(s: &str) -> Vec<u8> {
    let s = s.trim();
    if s.is_empty() {
        return Vec::new();
    }
    // Support space-separated bytes and contiguous hex.
    if s.as_bytes().iter().any(|b| b.is_ascii_whitespace()) {
        return s
            .split_whitespace()
            .filter(|p| !p.is_empty())
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let (Ok(hi), Ok(lo)) = (
            u8::from_str_radix(std::str::from_utf8(&bytes[i..i + 1]).unwrap_or(""), 16),
            u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 2]).unwrap_or(""), 16),
        ) {
            out.push((hi << 4) | lo);
        } else {
            break;
        }
        i += 2;
    }
    out
}
fn kind_name(k: InstrKind) -> &'static str {
    match k {
        InstrKind::Normal => "normal",
        InstrKind::Call => "call",
        InstrKind::Jump => "jump",
        InstrKind::CondJump => "condjump",
        InstrKind::Ret => "ret",
        InstrKind::Nop => "nop",
    }
}
fn parse_kind(s: &str) -> InstrKind {
    match s {
        "call" => InstrKind::Call,
        "jump" => InstrKind::Jump,
        "condjump" => InstrKind::CondJump,
        "ret" => InstrKind::Ret,
        "nop" => InstrKind::Nop,
        _ => InstrKind::Normal,
    }
}
fn opt_u64(v: Option<u64>) -> String {
    v.map(|x| format!("{x:X}"))
        .unwrap_or_else(|| "-".to_string())
}
fn parse_opt_u64(s: &str) -> Option<u64> {
    if s == "-" {
        None
    } else {
        u64::from_str_radix(s, 16).ok()
    }
}
fn parse_u64(s: &str) -> u64 {
    u64::from_str_radix(s.trim(), 16).unwrap_or(0)
}
pub fn save(db: &Database, state: &ProjectState) -> String {
    let mut out = String::new();
    out.push_str(&format!("DCPROJ {CURRENT_VERSION}\n"));
    out.push_str(&format!("title\t{}\n", esc(&db.title)));
    out.push_str(&format!(
        "path\t{}\n",
        esc(&db
            .path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default())
    ));
    out.push_str(&format!("arch\t{}\n", esc(&db.arch)));
    out.push_str(&format!("isa\t{}\n", esc(&db.isa)));
    out.push_str(&format!("format\t{}\n", esc(&db.format)));
    out.push_str(&format!("entry\t{:X}\n", db.entry));
    out.push_str(&format!("backend\t{}\n", esc(&state.backend)));
    out.push_str(&format!("view\t{}\n", esc(&state.active_view)));
    out.push_str(&format!("sel\t{}\n", opt_u64(state.selected_function)));
    if let Some(p) = &db.pdb_path {
        out.push_str(&format!("pdb\t{}\n", esc(p)));
    }
    for (name, data) in &db.debug_sections {
        out.push_str(&format!("debugsec\t{}\t{}\n", esc(name), hex_bytes(data)));
    }
    for s in &db.segments {
        out.push_str(&format!(
            "segment\t{}\t{:X}\t{:X}\t{}\t{}\t{}\n",
            esc(&s.name),
            s.addr,
            s.file_offset,
            s.executable as u8,
            s.writable as u8,
            hex_bytes(&s.data)
        ));
    }
    for i in &db.imports {
        out.push_str(&format!("import\t{}\t{}\n", opt_u64(i.addr), esc(&i.name)));
    }
    for (addr, name) in &db.data_symbols {
        out.push_str(&format!("datasym\t{addr:X}\t{}\n", esc(name)));
    }
    for s in &db.dispatch_sites {
        out.push_str(&format!(
            "dispatch\t{}\t{}\t{:X}\t{:X}\t{}\t{}\n",
            esc(&s.class_name),
            esc(&s.method_name),
            s.slot_offset,
            s.ea,
            s.kind.as_str(),
            s.is_class_method as u8
        ));
    }
    for x in &db.extra_xrefs {
        out.push_str(&format!(
            "xref\t{:X}\t{:X}\t{}\t{}\n",
            x.frm, x.to, x.ty, x.iscode as u8
        ));
    }
    for s in &db.strings {
        if let Some(cp) = s.encoding {
            out.push_str(&format!(
                "string\t{:X}\t{}\t{}\t{cp}\n",
                s.addr,
                esc(&s.text),
                s.kind.as_str()
            ));
        } else if s.kind != crate::model::StringKind::C {
            out.push_str(&format!(
                "string\t{:X}\t{}\t{}\n",
                s.addr,
                esc(&s.text),
                s.kind.as_str()
            ));
        } else {
            out.push_str(&format!("string\t{:X}\t{}\n", s.addr, esc(&s.text)));
        }
    }
    for t in &db.local_types {
        out.push_str(&format!("type\t{}\t{}\n", esc(&t.name), t.size));
        for (ty, name, off) in &t.fields {
            out.push_str(&format!("field\t{}\t{}\t{}\n", esc(ty), esc(name), off));
        }
    }
    for f in &db.functions {
        out.push_str(&format!(
            "function\t{:X}\t{:X}\t{}\t{}\n",
            f.addr,
            f.end,
            esc(&f.name),
            esc(&f.prototype)
        ));
        for ins in &f.instructions {
            out.push_str(&format!(
                "ins\t{:X}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                ins.addr,
                hex_bytes(&ins.bytes),
                esc(&ins.mnemonic),
                esc(&ins.operands),
                esc(ins.comment.as_deref().unwrap_or("")),
                opt_u64(ins.target),
                opt_u64(ins.rip_target),
                kind_name(ins.kind)
            ));
        }
        for pl in &f.pseudo {
            out.push_str(&format!(
                "pseudo\t{}\t{}\t{}\n",
                pl.indent,
                opt_u64(pl.addr),
                esc(&pl.text)
            ));
        }
        if let Some((name, module)) = &f.library {
            out.push_str(&format!("lib\t{}\t{}\n", esc(name), esc(module)));
        }
        for loc in &f.debug_locals {
            out.push_str(&format!("debuglocal\t{}\n", esc(loc)));
        }
        if let Some(frame) = db.dwarf_frame.get(&f.addr) {
            for (name, loc) in &frame.params {
                out.push_str(&format!("debugparam\t{}\n", esc(&format!("{name}@{loc}"))));
            }
            for (name, loc) in &frame.locals {
                out.push_str(&format!(
                    "debugdwarflocal\t{}\n",
                    esc(&format!("{name}@{loc}"))
                ));
            }
            for (name, ty) in &frame.var_types {
                out.push_str(&format!("debugdwarftype\t{}\t{}\n", esc(name), esc(ty)));
            }
            if let Some(frame_base) = &frame.frame_base {
                out.push_str(&format!("debugframebase\t{}\n", esc(frame_base)));
            }
        }
        out.push_str("endfunction\n");
    }
    let mut renames: Vec<_> = state.renames.iter().collect();
    renames.sort_by(|a, b| a.0.cmp(b.0));
    for (orig, new) in renames {
        out.push_str(&format!("rename\t{}\t{}\n", esc(orig), esc(new)));
    }
    let mut var_renames: Vec<_> = state.var_renames.iter().collect();
    var_renames.sort_by(|a, b| a.0.0.cmp(&b.0.0).then(a.0.1.cmp(&b.0.1)));
    for ((func, orig), new) in var_renames {
        out.push_str(&format!(
            "varrename\t{:X}\t{}\t{}\n",
            func,
            esc(orig),
            esc(new)
        ));
    }
    let mut retypes: Vec<_> = state.retypes.iter().collect();
    retypes.sort_by(|a, b| a.0.0.cmp(&b.0.0).then(a.0.1.cmp(&b.0.1)));
    for ((func, var), ty) in retypes {
        out.push_str(&format!("retype\t{:X}\t{}\t{}\n", func, esc(var), esc(ty)));
    }
    for bp in &state.breakpoints {
        out.push_str(&format!("breakpoint\t{bp:X}\n"));
    }
    for bm in &state.bookmarks {
        out.push_str(&format!("bookmark\t{bm:X}\n"));
    }
    out.push_str("end\n");
    out
}

pub fn load(text: &str) -> Result<(Database, ProjectState), String> {
    let mut lines = text.lines();
    match lines.next() {
        Some(first) => {
            let Some(version) = first.strip_prefix("DCPROJ ") else {
                return Err("not a DCPROJ file".into());
            };
            match version.trim().parse::<u32>() {
                // v1 and v2 bodies are identical and v3 only adds the
                // `view`/`sel` tags; version is checked only here.
                Ok(1) | Ok(2) | Ok(CURRENT_VERSION) => {}
                Ok(other) => {
                    return Err(format!(
                        "unsupported project version: {other} \
                         (supported versions: 1, 2, {CURRENT_VERSION})"
                    ));
                }
                Err(_) => {
                    return Err(format!(
                        "unsupported project version: {first:?} \
                         (expected 'DCPROJ 1', 'DCPROJ 2' or 'DCPROJ {CURRENT_VERSION}')"
                    ));
                }
            }
        }
        None => return Err("not a DCPROJ file".into()),
    }
    let mut db = Database::new("project", "unknown");
    let mut state = ProjectState {
        backend: "hexrays".to_string(),
        ..ProjectState::default()
    };
    let mut cur_func: Option<Function> = None;
    let mut cur_type: Option<LocalType> = None;
    for line in lines {
        if line == "end" {
            break;
        }
        let mut parts = line.splitn(2, '\t');
        let tag = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        match tag {
            "title" => db.title = unesc(rest),
            "path" => {
                let p = unesc(rest);
                db.path = if p.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(p))
                };
            }
            "arch" => db.arch = unesc(rest),
            "isa" => db.isa = unesc(rest),
            "format" => db.format = unesc(rest),
            "entry" => db.entry = parse_u64(rest),
            "backend" => state.backend = unesc(rest),
            "view" => state.active_view = unesc(rest),
            "sel" => state.selected_function = parse_opt_u64(rest),
            "pdb" => db.pdb_path = Some(unesc(rest)),
            "debugsec" => {
                let mut p = rest.splitn(2, '\t');
                let n = unesc(p.next().unwrap_or(""));
                let d = parse_hex_bytes(p.next().unwrap_or(""));
                db.debug_sections.push((n, d));
            }
            "segment" => {
                let p: Vec<&str> = rest.splitn(6, '\t').collect();
                if p.len() == 6 {
                    db.segments.push(Segment {
                        name: unesc(p[0]),
                        addr: parse_u64(p[1]),
                        file_offset: parse_u64(p[2]),
                        executable: p[3] == "1",
                        writable: p[4] == "1",
                        data: parse_hex_bytes(p[5]),
                    });
                }
            }
            "import" => {
                let mut p = rest.splitn(2, '\t');
                let a = parse_opt_u64(p.next().unwrap_or("-"));
                let n = unesc(p.next().unwrap_or(""));
                db.imports.push(Import { name: n, addr: a });
            }
            "datasym" => {
                let mut p = rest.splitn(2, '\t');
                let a = parse_u64(p.next().unwrap_or("0"));
                let n = unesc(p.next().unwrap_or(""));
                db.data_symbols.push((a, n));
            }
            "dispatch" => {
                let p: Vec<&str> = rest.splitn(7, '\t').collect();
                if p.len() == 7
                    && let Some(kind) =
                        crate::disassembly::rtti::dispatch::DispatchKind::from_str(p[5])
                {
                    db.dispatch_sites
                        .push(crate::disassembly::rtti::dispatch::DispatchSite::new(
                            unesc(p[0]),
                            unesc(p[1]),
                            parse_u64(p[2]),
                            parse_u64(p[3]),
                            kind,
                            p[6] == "1",
                        ));
                }
            }
            "xref" => {
                let p: Vec<&str> = rest.splitn(4, '\t').collect();
                if p.len() == 4 {
                    db.extra_xrefs.push(crate::model::ExtraXref {
                        frm: parse_u64(p[0]),
                        to: parse_u64(p[1]),
                        ty: p[2].parse::<u64>().unwrap_or(0),
                        iscode: p[3] == "1",
                    });
                }
            }
            "string" => {
                let p: Vec<&str> = rest.splitn(4, '\t').collect();
                let a = parse_u64(p.first().copied().unwrap_or("0"));
                let t = unesc(p.get(1).copied().unwrap_or(""));
                let kind = crate::model::StringKind::from_str(p.get(2).copied().unwrap_or(""));
                let encoding = p.get(3).and_then(|s| s.parse::<u32>().ok());
                db.strings.push(DataString {
                    addr: a,
                    text: t,
                    kind,
                    encoding,
                });
            }
            "type" => {
                if let Some(t) = cur_type.take() {
                    db.local_types.push(t);
                }
                let mut p = rest.splitn(2, '\t');
                let n = unesc(p.next().unwrap_or(""));
                let sz = p.next().unwrap_or("0").parse::<usize>().unwrap_or(0);
                cur_type = Some(LocalType {
                    name: n,
                    size: sz,
                    fields: Vec::new(),
                });
            }
            "field" => {
                let p: Vec<&str> = rest.splitn(3, '\t').collect();
                if p.len() == 3 {
                    if let Some(t) = cur_type.as_mut() {
                        t.fields.push((
                            unesc(p[0]),
                            unesc(p[1]),
                            p[2].parse::<usize>().unwrap_or(0),
                        ));
                    }
                }
            }
            "function" => {
                if let Some(t) = cur_type.take() {
                    db.local_types.push(t);
                }
                if let Some(f) = cur_func.take() {
                    db.functions.push(f);
                }
                let p: Vec<&str> = rest.splitn(4, '\t').collect();
                if p.len() == 4 {
                    cur_func = Some(Function {
                        addr: parse_u64(p[0]),
                        end: parse_u64(p[1]),
                        name: unesc(p[2]),
                        instructions: Vec::new(),
                        pseudo: Vec::new(),
                        prototype: unesc(p[3]),
                        debug_locals: Vec::new(),
                        library: None,
                    });
                }
            }
            "ins" => {
                if let Some(f) = cur_func.as_mut() {
                    let p: Vec<&str> = rest.splitn(8, '\t').collect();
                    if p.len() == 8 {
                        let mut ins = Instruction::new(
                            parse_u64(p[0]),
                            parse_hex_bytes(p[1]),
                            &unesc(p[2]),
                            &unesc(p[3]),
                        );
                        let c = unesc(p[4]);
                        ins.comment = if c.is_empty() { None } else { Some(c) };
                        ins.target = parse_opt_u64(p[5]);
                        ins.rip_target = parse_opt_u64(p[6]);
                        ins.kind = parse_kind(p[7]);
                        f.instructions.push(ins);
                    }
                }
            }
            "pseudo" => {
                if let Some(f) = cur_func.as_mut() {
                    let p: Vec<&str> = rest.splitn(3, '\t').collect();
                    if p.len() == 3 {
                        f.pseudo.push(PseudoLine::new(
                            p[0].parse::<u8>().unwrap_or(0),
                            unesc(p[2]),
                            parse_opt_u64(p[1]),
                        ));
                    }
                }
            }
            "lib" => {
                if let Some(f) = cur_func.as_mut() {
                    let mut p = rest.splitn(2, '\t');
                    let n = unesc(p.next().unwrap_or(""));
                    let m = unesc(p.next().unwrap_or(""));
                    f.library = Some((n, m));
                }
            }
            "debuglocal" => {
                if let Some(f) = cur_func.as_mut() {
                    f.debug_locals.push(unesc(rest));
                }
            }
            k @ ("debugparam" | "debugdwarflocal") => {
                if let Some(f) = cur_func.as_ref() {
                    let entry = unesc(rest);
                    let (name, loc) = entry.split_once('@').unwrap_or((&entry, ""));
                    let frame = db.dwarf_frame.entry(f.addr).or_default();
                    let list = if k == "debugparam" {
                        &mut frame.params
                    } else {
                        &mut frame.locals
                    };
                    if !list.iter().any(|(n, _)| n == name) {
                        list.push((name.to_string(), loc.to_string()));
                    }
                }
            }
            "debugdwarftype" => {
                if let Some(f) = cur_func.as_ref() {
                    let mut p = rest.splitn(2, '\t');
                    let name = unesc(p.next().unwrap_or(""));
                    let ty = unesc(p.next().unwrap_or(""));
                    let frame = db.dwarf_frame.entry(f.addr).or_default();
                    if !frame.var_types.iter().any(|(n, _)| n == &name) {
                        frame.var_types.push((name, ty));
                    }
                }
            }
            "debugframebase" => {
                if let Some(f) = cur_func.as_ref() {
                    let text = rest.trim();
                    if !text.is_empty() {
                        db.dwarf_frame.entry(f.addr).or_default().frame_base =
                            Some(text.to_string());
                    }
                }
            }
            "endfunction" => {
                if let Some(f) = cur_func.take() {
                    db.functions.push(f);
                }
            }
            "rename" => {
                let mut p = rest.splitn(2, '\t');
                let orig = unesc(p.next().unwrap_or(""));
                let new = unesc(p.next().unwrap_or(""));
                if !orig.is_empty() && !new.is_empty() {
                    state.renames.insert(orig, new);
                }
            }
            "varrename" => {
                let p: Vec<&str> = rest.splitn(3, '\t').collect();
                if p.len() == 3 {
                    let func = parse_u64(p[0]);
                    let orig = unesc(p[1]);
                    let new = unesc(p[2]);
                    if !orig.is_empty() && !new.is_empty() {
                        state.var_renames.insert((func, orig), new);
                    }
                }
            }
            "retype" => {
                let p: Vec<&str> = rest.splitn(3, '\t').collect();
                if p.len() == 3 {
                    let func = parse_u64(p[0]);
                    let var = unesc(p[1]);
                    let ty = unesc(p[2]);
                    if !var.is_empty() && !ty.is_empty() {
                        state.retypes.insert((func, var), ty);
                    }
                }
            }
            "breakpoint" => {
                let a = parse_u64(rest);
                if a != 0 || rest.trim() == "0" {
                    state.breakpoints.insert(a);
                }
            }
            "bookmark" => {
                let a = parse_u64(rest);
                if a != 0 || rest.trim() == "0" {
                    state.bookmarks.insert(a);
                }
            }
            _ => {}
        }
    }
    if let Some(f) = cur_func.take() {
        db.functions.push(f);
    }
    if let Some(t) = cur_type.take() {
        db.local_types.push(t);
    }
    Ok((db, state))
}
