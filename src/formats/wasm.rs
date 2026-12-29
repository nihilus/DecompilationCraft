//! WebAssembly (`.wasm`) loader.
//!
//! Parses the `\0asm` header (magic + version 1) and the section stream
//! (id byte + LEB128 size): type (1), import (2), function (3), table (4),
//! memory (5), global (6), export (7), start (8), code (10) and data (11),
//! plus custom sections (0), of which only `name` is read. Any other
//! section (element 9, datacount 12, ...) is skipped by its size.
//!
//! Address model: Wasm has no flat address space, so — for traceability
//! back to the file — a code body's segment *and* function address are
//! the body's file offset (the byte just after its size LEB128), and the
//! segment data is the whole body including the locals declaration.
//! Instructions are decoded from the expression that follows the locals,
//! at their true file offsets, so the first instruction address sits a
//! few bytes past the function start. One segment per code body.
//!
//! Function names come from the `name` custom section's function-names
//! subsection (keyed by global function index, imports included) when
//! present, else `func$N` with the global index. Function imports become
//! `db.imports` as `module.name` with `addr: None` (there is no stub);
//! table/memory/global/tag imports are reported as load messages instead
//! of being folded into the function import list. Exports of defined
//! functions go to `data_symbols` (address -> export name); every other
//! export (imported function, table, memory, global, ...) is reported as
//! a load message. `entry` is the start section's function address, or 0
//! when there is no start section or it names an imported function.
//!
//! Limits: no validation/type checking is done. A section whose content
//! does not parse (bad type form, malformed body, ...) is skipped with a
//! load message, keeping whatever earlier sections yielded; only header
//! and section-framing errors (truncation past EOF) fail the load. GC
//! type forms abort the type section. Data segments are counted and
//! reported but not materialised as segments or strings (there is no
//! linearmemory address assignment here), and only the function-names
//! name subsection is used. Instruction decoding is `isa::wasm`'s, with
//! its resync caveats; skipping const expressions (global/data offsets)
//! reuses that decoder.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, Import};
use std::collections::HashMap;
use std::path::PathBuf;

pub struct WasmLoader;

const MAGIC: [u8; 4] = [0, b'a', b's', b'm'];

#[derive(Clone, Debug, Default)]
struct FuncType {
    params: Vec<String>,
    results: Vec<String>,
}

#[derive(Clone, Debug)]
struct Export {
    name: String,
    kind: u8,
    index: u32,
}

#[derive(Clone, Debug)]
struct Body {
    start: u64, // file offset just after the body-size LEB128
    end: u64,
    expr_start: u64, // file offset just after the locals declaration
}

#[derive(Default)]
struct Parsed {
    types: Vec<FuncType>,
    func_types: Vec<u32>,
    func_imports: Vec<String>,
    imported_funcs: u32,
    other_imports: Vec<String>,
    exports: Vec<Export>,
    start: Option<u32>,
    bodies: Vec<Body>,
    names: HashMap<u32, String>,
    tables: u32,
    memories: u32,
    globals: u32,
    data_segments: u32,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8], pos: usize, end: usize) -> Self {
        Self { b, pos, end }
    }

    fn remaining(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }

    fn byte(&mut self) -> Result<u8, String> {
        if self.pos >= self.end {
            return Err("unexpected end of section".into());
        }
        let v = self.b[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn leb_u32(&mut self) -> Result<u32, String> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        for _ in 0..5 {
            let byte = self.byte()?;
            result |= ((byte & 0x7F) as u64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                return u32::try_from(result).map_err(|_| "LEB128 value overflows u32".into());
            }
        }
        Err("overlong LEB128 u32".into())
    }

    fn leb_u64(&mut self) -> Result<u64, String> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = self.byte()?;
            if shift < 64 {
                result |= ((byte & 0x7F) as u64) << shift;
            }
            shift += 7;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err("overlong LEB128 u64".into())
    }

    fn leb_s33(&mut self) -> Result<i64, String> {
        let mut result: i64 = 0;
        let mut shift = 0u32;
        for _ in 0..5 {
            let byte = self.byte()?;
            result |= ((byte & 0x7F) as i64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    result |= -1i64 << shift;
                }
                return Ok(result);
            }
        }
        Err("overlong LEB128 s33".into())
    }

    fn name(&mut self) -> Result<String, String> {
        let len = self.leb_u32()? as usize;
        if len > self.remaining() {
            return Err("name runs past end of section".into());
        }
        let raw = &self.b[self.pos..self.pos + len];
        self.pos += len;
        Ok(String::from_utf8_lossy(raw).into_owned())
    }

    fn valtype(&mut self) -> Result<String, String> {
        let b = self.byte()?;
        let mut name = match b {
            0x7F => "i32".to_string(),
            0x7E => "i64".to_string(),
            0x7D => "f32".to_string(),
            0x7C => "f64".to_string(),
            0x7B => "v128".to_string(),
            0x78 => "i8".to_string(),
            0x77 => "i16".to_string(),
            0x70 => "funcref".to_string(),
            0x6F => "externref".to_string(),
            0x64 => "ref".to_string(),
            0x63 => "ref null".to_string(),
            _ => format!("0x{b:02X}"),
        };
        if b == 0x64 || b == 0x63 {
            let ht = self.leb_s33()?;
            let heap = match ht {
                -16 => "func".to_string(),
                -17 => "extern".to_string(),
                _ if ht >= 0 => format!("$type{ht}"),
                _ => ht.to_string(),
            };
            name = format!("{name} {heap}");
        }
        Ok(name)
    }

    fn limits(&mut self) -> Result<(u64, Option<u64>), String> {
        // flag: bit0 has-max, bit1 shared, bit2 memory64; others tolerated.
        let flag = self.byte()?;
        let min = self.leb_u64()?;
        let max = if flag & 0x01 != 0 {
            Some(self.leb_u64()?)
        } else {
            None
        };
        Ok((min, max))
    }

    /// Skip a const/instruction expression up to and including its `end`
    /// at nesting depth 0, using the ISA decoder's lengths.
    fn skip_expr(&mut self) -> Result<(), String> {
        let start = self.pos;
        let ins = crate::isa::wasm::sweep(&self.b[start..self.end], start as u64);
        let mut depth: i64 = 0;
        for i in &ins {
            match i.mnemonic.as_str() {
                "block" | "loop" | "if" => depth += 1,
                "end" => {
                    if depth == 0 {
                        self.pos = (i.addr + i.bytes.len() as u64) as usize;
                        return Ok(());
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        Err("unterminated expression".into())
    }

    fn skip_bytes(&mut self) -> Result<u32, String> {
        let len = self.leb_u32()?;
        let len = len as usize;
        if len > self.remaining() {
            return Err("byte vector runs past end of section".into());
        }
        self.pos += len;
        Ok(len as u32)
    }
}

fn parse_types(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    for _ in 0..count {
        let form = r.byte()?;
        if form != 0x60 {
            return Err(format!(
                "unsupported type form 0x{form:02X} (GC types not parsed)"
            ));
        }
        let read_types = |r: &mut Reader| -> Result<Vec<String>, String> {
            let n = r.leb_u32()?;
            let mut out = Vec::new();
            for _ in 0..n {
                out.push(r.valtype()?);
            }
            Ok(out)
        };
        let params = read_types(r)?;
        let results = read_types(r)?;
        p.types.push(FuncType { params, results });
    }
    Ok(())
}

fn parse_imports(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    for _ in 0..count {
        let module = r.name()?;
        let name = r.name()?;
        match r.byte()? {
            0 => {
                let _typeidx = r.leb_u32()?;
                p.imported_funcs += 1;
                p.func_imports.push(format!("{module}.{name}"));
            }
            1 => {
                let _elemtype = r.valtype()?;
                let _limits = r.limits()?;
                p.other_imports
                    .push(format!("[wasm] import '{module}.{name}' (table)"));
            }
            2 => {
                let _limits = r.limits()?;
                p.other_imports
                    .push(format!("[wasm] import '{module}.{name}' (memory)"));
            }
            3 => {
                let _valtype = r.valtype()?;
                let _mutability = r.byte()?;
                p.other_imports
                    .push(format!("[wasm] import '{module}.{name}' (global)"));
            }
            4 => {
                let _attribute = r.byte()?;
                let _typeidx = r.leb_u32()?;
                p.other_imports
                    .push(format!("[wasm] import '{module}.{name}' (tag)"));
            }
            kind => return Err(format!("unknown import kind {kind}")),
        }
    }
    Ok(())
}

fn parse_functions(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    for _ in 0..count {
        p.func_types.push(r.leb_u32()?);
    }
    Ok(())
}

fn parse_tables(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    p.tables = count;
    for _ in 0..count {
        let _elemtype = r.valtype()?;
        let _limits = r.limits()?;
    }
    Ok(())
}

fn parse_memories(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    p.memories = count;
    for _ in 0..count {
        let _limits = r.limits()?;
    }
    Ok(())
}

fn parse_globals(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    p.globals = count;
    for _ in 0..count {
        let _valtype = r.valtype()?;
        let _mutability = r.byte()?;
        r.skip_expr()?;
    }
    Ok(())
}

fn parse_exports(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    for _ in 0..count {
        let name = r.name()?;
        let kind = r.byte()?;
        let index = r.leb_u32()?;
        p.exports.push(Export { name, kind, index });
    }
    Ok(())
}

fn parse_code(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    for _ in 0..count {
        let size = r.leb_u32()? as usize;
        let start = r.pos;
        let end = start
            .checked_add(size)
            .ok_or("function body size overflow")?;
        if end > r.end {
            return Err("function body runs past end of code section".into());
        }
        // Locals: vec(count) of (n LEB128, valtype). The expression
        // follows; on a locals parse failure the whole body is treated
        // as the expression (decode will resync per .inst rules).
        let mut expr_start = start;
        let mut locals = Reader::new(r.b, start, end);
        let locals_result = (|| -> Result<usize, String> {
            let decls = locals.leb_u32()?;
            for _ in 0..decls {
                let _n = locals.leb_u32()?;
                let _t = locals.valtype()?;
            }
            Ok(locals.pos)
        })();
        if let Ok(pos) = locals_result {
            expr_start = pos;
        }
        p.bodies.push(Body {
            start: start as u64,
            end: end as u64,
            expr_start: expr_start as u64,
        });
        r.pos = end;
    }
    Ok(())
}

fn parse_data(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let count = r.leb_u32()?;
    p.data_segments = count;
    for _ in 0..count {
        match r.leb_u32()? {
            0 => {
                r.skip_expr()?;
                let _len = r.skip_bytes()?;
            }
            1 => {
                let _len = r.skip_bytes()?;
            }
            2 => {
                let _memidx = r.leb_u32()?;
                r.skip_expr()?;
                let _len = r.skip_bytes()?;
            }
            flag => return Err(format!("unknown data segment flag {flag}")),
        }
    }
    Ok(())
}

fn parse_custom(r: &mut Reader, p: &mut Parsed) -> Result<(), String> {
    let section_name = r.name()?;
    if section_name != "name" {
        return Ok(()); // other custom sections are ignored
    }
    while r.pos < r.end {
        let sub_id = r.leb_u32()?;
        let sub_size = r.leb_u32()? as usize;
        let sub_start = r.pos;
        let sub_end = sub_start
            .checked_add(sub_size)
            .ok_or("name subsection size overflow")?;
        if sub_end > r.end {
            return Err("name subsection runs past end of custom section".into());
        }
        if sub_id == 1 {
            // Function names: vec(funcidx, name).
            let mut sub = Reader::new(r.b, sub_start, sub_end);
            let count = sub.leb_u32()?;
            for _ in 0..count {
                let idx = sub.leb_u32()?;
                let nm = sub.name()?;
                p.names.insert(idx, nm);
            }
        }
        r.pos = sub_end;
    }
    Ok(())
}

impl BinaryFormat for WasmLoader {
    fn id(&self) -> &'static str {
        "wasm"
    }
    fn name(&self) -> &'static str {
        "WebAssembly (.wasm)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.len() >= 4 && bytes[..4] == MAGIC
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if bytes.len() < 8 {
            return Err("truncated WebAssembly header".into());
        }
        if bytes[..4] != MAGIC {
            return Err("not a WebAssembly module (bad magic)".into());
        }
        if bytes[4..8] != [1, 0, 0, 0] {
            return Err(format!(
                "unsupported WebAssembly version {:02X} {:02X} {:02X} {:02X}",
                bytes[4], bytes[5], bytes[6], bytes[7]
            ));
        }

        let mut p = Parsed::default();
        let mut section_messages: Vec<String> = Vec::new();
        let mut outer = Reader::new(bytes, 8, bytes.len());
        while outer.pos < outer.end {
            let id_at = outer.pos;
            let id = outer
                .leb_u32()
                .map_err(|e| format!("section id at {id_at}: {e}"))?;
            let size = outer
                .leb_u32()
                .map_err(|e| format!("section size at {id_at}: {e}"))?
                as usize;
            let payload_start = outer.pos;
            let payload_end = payload_start
                .checked_add(size)
                .ok_or_else(|| format!("section {id} size overflow at {id_at}"))?;
            if payload_end > bytes.len() {
                return Err(format!("section {id} at {id_at} extends past end of file"));
            }
            let mut r = Reader::new(bytes, payload_start, payload_end);
            let result = match id {
                0 => parse_custom(&mut r, &mut p),
                1 => parse_types(&mut r, &mut p),
                2 => parse_imports(&mut r, &mut p),
                3 => parse_functions(&mut r, &mut p),
                4 => parse_tables(&mut r, &mut p),
                5 => parse_memories(&mut r, &mut p),
                6 => parse_globals(&mut r, &mut p),
                7 => parse_exports(&mut r, &mut p),
                8 => (|| {
                    p.start = Some(r.leb_u32()?);
                    Ok(())
                })(),
                10 => parse_code(&mut r, &mut p),
                11 => parse_data(&mut r, &mut p),
                _ => {
                    section_messages.push(format!(
                        "[wasm] skipped section {id} ({} bytes at file offset {payload_start})",
                        payload_end - payload_start
                    ));
                    Ok(())
                }
            };
            if let Err(e) = result {
                section_messages.push(format!("[wasm] section {id} skipped: {e}"));
            }
            outer.pos = payload_end;
        }

        let title = path
            .as_ref()
            .and_then(|x| x.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "module.wasm".to_string());
        let mut db = Database::new(&title, "WebAssembly");
        db.path = path;
        db.isa = "wasm".to_string();
        db.format = self.id().to_string();
        db.calling_convention = Some("WebAssembly stack machine".to_string());

        for name in &p.func_imports {
            db.imports.push(Import {
                name: name.clone(),
                addr: None,
            });
        }
        db.load_messages.extend(p.other_imports.iter().cloned());
        db.load_messages.extend(section_messages);

        if !p.func_types.is_empty() || !p.bodies.is_empty() {
            if p.func_types.len() != p.bodies.len() {
                db.load_messages.push(format!(
                    "[wasm] function section declares {} defined function(s) but code section has {} bod{}",
                    p.func_types.len(),
                    p.bodies.len(),
                    if p.bodies.len() == 1 { "y" } else { "ies" }
                ));
            }
        }

        // One segment + function per code body, keyed by global index.
        let mut addr_by_func: HashMap<u32, u64> = HashMap::new();
        for (i, body) in p.bodies.iter().enumerate() {
            let global = p.imported_funcs + i as u32;
            let data = bytes[body.start as usize..body.end as usize].to_vec();
            db.segments.push(segment(
                &format!("CODE_{global}"),
                body.start,
                data,
                body.start,
                true,
                false,
            ));
            let name = p
                .names
                .get(&global)
                .cloned()
                .unwrap_or_else(|| format!("func${global}"));
            let prototype = match p.func_types.get(i).and_then(|t| p.types.get(*t as usize)) {
                Some(ty) => {
                    let params = ty.params.join(", ");
                    if ty.results.is_empty() {
                        format!("func {name}({params})")
                    } else {
                        format!("func {name}({params}) -> {}", ty.results.join(", "))
                    }
                }
                None => name.clone(),
            };
            let instructions = crate::isa::wasm::sweep(
                &bytes[body.expr_start as usize..body.end as usize],
                body.expr_start,
            );
            addr_by_func.insert(global, body.start);
            db.functions.push(Function {
                addr: body.start,
                end: body.end,
                name,
                instructions,
                pseudo: Vec::new(),
                prototype,
                debug_locals: Vec::new(),
                library: None,
            });
        }

        // Entry: the start section's function, when it is defined here.
        match p.start {
            Some(idx) => match addr_by_func.get(&idx) {
                Some(&addr) => db.entry = addr,
                None => db.load_messages.push(format!(
                    "[wasm] start function {idx} is imported or out of range; entry left 0"
                )),
            },
            None => db
                .load_messages
                .push("[wasm] no start section; entry left 0".into()),
        }

        // Exports: defined functions become data symbols; the rest is
        // reported (their address/index spaces have no db slot).
        for export in &p.exports {
            match export.kind {
                0 => match addr_by_func.get(&export.index) {
                    Some(&addr) => db.data_symbols.push((addr, export.name.clone())),
                    None => db.load_messages.push(format!(
                        "[wasm] export '{}' -> imported/absent function {}",
                        export.name, export.index
                    )),
                },
                1 => db.load_messages.push(format!(
                    "[wasm] export '{}' -> table {}",
                    export.name, export.index
                )),
                2 => db.load_messages.push(format!(
                    "[wasm] export '{}' -> memory {}",
                    export.name, export.index
                )),
                3 => db.load_messages.push(format!(
                    "[wasm] export '{}' -> global {}",
                    export.name, export.index
                )),
                kind => db.load_messages.push(format!(
                    "[wasm] export '{}' -> kind {kind} index {} (unsupported)",
                    export.name, export.index
                )),
            }
        }

        db.load_messages.push(format!(
            "[wasm] WebAssembly 1.0 module: {} type(s), {} imported function(s), {} defined function(s), {} table(s), {} memory section entr{}, {} global(s), {} data segment(s); {} code segment(s) addressed by file offset",
            p.types.len(),
            p.imported_funcs,
            p.bodies.len(),
            p.tables,
            p.memories,
            if p.memories == 1 { "y" } else { "ies" },
            p.globals,
            p.data_segments,
            db.segments.len(),
        ));
        if p.bodies.is_empty() {
            db.load_messages.push("[wasm] no code bodies found".into());
        }
        Ok(db)
    }
}
