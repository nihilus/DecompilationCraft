//! Dalvik Executable (`.dex`) loader.
//!
//! Parses the 0x70-byte header (`dex\n0xx\0`, endian tag, id tables,
//! data section), string/type/proto/field/method/class_def tables,
//! ULEB128 `class_data_item` method lists and `code_item` instruction
//! arrays, then disassembles each method's `insns` with `isa::dalvik`.
//!
//! Address model: DEX has no image base, so base is 0 and virtual
//! addresses equal file offsets. A single executable segment holds the
//! whole file; string addresses are `string_data_off` and function
//! addresses are `code_off + 16` (the first 16-bit code unit of
//! `code_item::insns`), so Dalvik branch targets computed from that
//! base are absolute file offsets. The `code_item` header, `try`
//! table, handler list and `debug_info_item` are not decoded into
//! instructions; `map_off`, annotations and static values are skipped.
//!
//! Optimized DEX (`dey\n036\0`, ODEX) is recognised but not parsed —
//! its header/auxiliary data differ from plain DEX. APK containers
//! (a ZIP of `classes*.dex`) are not unpacked here.

use super::{BinaryFormat, segment};
use crate::model::{DataString, Database, Function, Instruction, StringKind};
use std::path::PathBuf;

pub struct DexLoader;

const MAGIC_DEX: &[u8; 4] = b"dex\n";
const MAGIC_DEY: &[u8; 4] = b"dey\n";
const SUPPORTED_VERSIONS: [&str; 6] = ["035", "037", "038", "039", "040", "041"];
const HEADER_SIZE: usize = 0x70;
const ENDIAN_LE: [u8; 4] = [0x78, 0x56, 0x34, 0x12];
const NO_INDEX: u32 = 0xFFFF_FFFF;
const MAX_IDS: u32 = 65535;
const MAX_FILE_SIZE: usize = 64 * 1024 * 1024;
const MAX_DATA_SIZE: u32 = 64 * 1024 * 1024;
const MAX_INSNS_UNITS: u32 = 65536;
const MAX_STRING_UTF16: u32 = 1 << 20;
const MAX_FUNCTIONS: usize = 4096;
const MAX_CLASS_MESSAGES: usize = 8;
const MAX_COMMENT_CHARS: usize = 120;

#[derive(Clone, Copy)]
struct Header {
    checksum: u32,
    file_size: u32,
    header_size: u32,
    endian_tag: u32,
    link_size: u32,
    link_off: u32,
    string_ids_size: u32,
    string_ids_off: u32,
    type_ids_size: u32,
    type_ids_off: u32,
    proto_ids_size: u32,
    proto_ids_off: u32,
    field_ids_size: u32,
    field_ids_off: u32,
    method_ids_size: u32,
    method_ids_off: u32,
    class_defs_size: u32,
    class_defs_off: u32,
    data_size: u32,
    data_off: u32,
}

fn u16_at(b: &[u8], off: usize, le: bool) -> u16 {
    let raw = [b[off], b[off + 1]];
    if le {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    }
}

fn u32_at(b: &[u8], off: usize, le: bool) -> u32 {
    let raw = [b[off], b[off + 1], b[off + 2], b[off + 3]];
    if le {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    }
}

impl Header {
    fn parse(b: &[u8], le: bool) -> Self {
        Self {
            checksum: u32_at(b, 0x08, le),
            file_size: u32_at(b, 0x20, le),
            header_size: u32_at(b, 0x24, le),
            endian_tag: u32_at(b, 0x28, le),
            link_size: u32_at(b, 0x2c, le),
            link_off: u32_at(b, 0x30, le),
            string_ids_size: u32_at(b, 0x38, le),
            string_ids_off: u32_at(b, 0x3c, le),
            type_ids_size: u32_at(b, 0x40, le),
            type_ids_off: u32_at(b, 0x44, le),
            proto_ids_size: u32_at(b, 0x48, le),
            proto_ids_off: u32_at(b, 0x4c, le),
            field_ids_size: u32_at(b, 0x50, le),
            field_ids_off: u32_at(b, 0x54, le),
            method_ids_size: u32_at(b, 0x58, le),
            method_ids_off: u32_at(b, 0x5c, le),
            class_defs_size: u32_at(b, 0x60, le),
            class_defs_off: u32_at(b, 0x64, le),
            data_size: u32_at(b, 0x68, le),
            data_off: u32_at(b, 0x6c, le),
        }
    }
}

/// End of the variable-length data section, clamped to `file_size`.
fn data_end(h: &Header) -> usize {
    let hi = if h.data_size > 0 {
        (h.data_off as usize).saturating_add(h.data_size as usize)
    } else {
        h.file_size as usize
    };
    hi.min(h.file_size as usize)
}

fn table<'a>(
    data: &'a [u8],
    h: &Header,
    name: &str,
    count: u32,
    off: u32,
    stride: usize,
) -> Result<&'a [u8], String> {
    if count == 0 {
        return Ok(&[]);
    }
    if count > MAX_IDS {
        return Err(format!("[DEX] {name} count {count} exceeds cap {MAX_IDS}"));
    }
    let len = (count as usize)
        .checked_mul(stride)
        .ok_or_else(|| format!("[DEX] {name} table size overflow"))?;
    let start = off as usize;
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("[DEX] {name} table offset overflow"))?;
    if start < HEADER_SIZE || end > h.file_size as usize {
        return Err(format!(
            "[DEX] {name} table [#{start:#x}..#{end:#x}) out of bounds"
        ));
    }
    Ok(&data[start..end])
}

fn data_span<'a>(
    data: &'a [u8],
    h: &Header,
    off: u32,
    len: usize,
    what: &str,
) -> Result<&'a [u8], String> {
    let lo = (h.data_off as usize).max(HEADER_SIZE);
    let hi = data_end(h).max(lo);
    let start = off as usize;
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("[DEX] {what} offset overflow"))?;
    if start < lo || end > hi {
        return Err(format!(
            "[DEX] {what} at #{start:#x} ({len} bytes) outside data section [#{lo:#x}..#{hi:#x})"
        ));
    }
    Ok(&data[start..end])
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    fn new(b: &'a [u8], start: usize, end: usize) -> Self {
        Self { b, pos: start, end }
    }

    fn uleb128(&mut self) -> Result<u32, String> {
        let mut result = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            if self.pos >= self.end {
                return Err("[DEX] ULEB128 runs past end of data section".into());
            }
            let byte = self.b[self.pos];
            self.pos += 1;
            if shift == 28 && (byte & 0x70) != 0 {
                return Err("[DEX] ULEB128 overflows u32".into());
            }
            result |= ((byte & 0x7f) as u32) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err("[DEX] overlong ULEB128".into())
    }
}

/// MUTF-8 differs from UTF-8 in encoding U+0000 as `C0 80` and
/// supplementary code points as two 3-byte surrogate encodings.
/// NUL is normalised; malformed sequences (including lone surrogates)
/// become U+FFFD via `from_utf8_lossy`.
fn decode_mutf8(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == 0xc0 && i + 1 < raw.len() && raw[i + 1] == 0x80 {
            out.push(0);
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn type_name(desc: &str) -> String {
    let mut dims = 0usize;
    let mut base = desc;
    while let Some(rest) = base.strip_prefix('[') {
        dims += 1;
        if dims > 64 {
            return desc.to_string();
        }
        base = rest;
    }
    let name = match base {
        "V" => "void".to_string(),
        "Z" => "boolean".to_string(),
        "B" => "byte".to_string(),
        "C" => "char".to_string(),
        "S" => "short".to_string(),
        "I" => "int".to_string(),
        "J" => "long".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        _ if base.starts_with('L') && base.ends_with(';') && base.len() >= 3 => {
            base[1..base.len() - 1].replace('/', ".")
        }
        _ => base.to_string(),
    };
    if dims > 0 {
        format!("{name}{}", "[]".repeat(dims))
    } else {
        name
    }
}

fn access_flags(flags: u32) -> String {
    const NAMES: [(u32, &str); 8] = [
        (0x0001, "public"),
        (0x0010, "final"),
        (0x0020, "super"),
        (0x0200, "interface"),
        (0x0400, "abstract"),
        (0x1000, "synthetic"),
        (0x2000, "annotation"),
        (0x4000, "enum"),
    ];
    let list: Vec<&str> = NAMES
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if list.is_empty() {
        format!("0x{flags:08x}")
    } else {
        format!("{} (0x{flags:08x})", list.join(" "))
    }
}

struct Proto {
    shorty_idx: u32,
    return_type_idx: u32,
    parameters: Vec<u32>,
}

struct Field {
    class_idx: u16,
    type_idx: u16,
    name_idx: u32,
}

struct Method {
    class_idx: u16,
    proto_idx: u16,
    name_idx: u32,
}

struct ClassDef {
    class_idx: u32,
    access_flags: u32,
    superclass_idx: u32,
    interfaces: Vec<u32>,
    source_file_idx: u32,
    class_data_off: u32,
}

#[derive(Default)]
struct Tables {
    strings: Vec<(u64, String)>,
    type_descs: Vec<String>,
    protos: Vec<Proto>,
    fields: Vec<Field>,
    methods: Vec<Method>,
    class_defs: Vec<ClassDef>,
}

impl Tables {
    fn str(&self, idx: u32) -> Option<&str> {
        self.strings.get(idx as usize).map(|(_, s)| s.as_str())
    }

    fn type_desc(&self, idx: u32) -> Option<&str> {
        self.type_descs.get(idx as usize).map(|s| s.as_str())
    }

    fn type_name(&self, idx: u32) -> Option<String> {
        Some(type_name(self.type_desc(idx)?))
    }

    fn method_display(&self, idx: u32) -> Option<(String, String)> {
        let m = self.methods.get(idx as usize)?;
        let class = self.type_name(m.class_idx as u32)?;
        let name = self.str(m.name_idx)?;
        let proto = self.protos.get(m.proto_idx as usize)?;
        let ret = self.type_name(proto.return_type_idx)?;
        let mut params = Vec::with_capacity(proto.parameters.len());
        for &t in &proto.parameters {
            params.push(self.type_name(t)?);
        }
        let display = format!("{class}.{name}({})", params.join(", "));
        let signature = format!("{ret} {display}");
        Some((display, signature))
    }

    fn field_display(&self, idx: u32) -> Option<String> {
        let f = self.fields.get(idx as usize)?;
        Some(format!(
            "{}.{}:{}",
            self.type_name(f.class_idx as u32)?,
            self.str(f.name_idx)?,
            self.type_name(f.type_idx as u32)?
        ))
    }
}

fn parse_string_data(data: &[u8], h: &Header, off: u32) -> Result<(u64, String), String> {
    data_span(data, h, off, 1, "string_data")?;
    let hi = data_end(h);
    let mut cur = Cursor::new(data, off as usize, hi);
    let utf16_len = cur.uleb128()?;
    if utf16_len > MAX_STRING_UTF16 {
        return Err(format!(
            "[DEX] string at #{off:#x} length {utf16_len} exceeds cap"
        ));
    }
    let rest = data
        .get(cur.pos..hi)
        .ok_or_else(|| format!("[DEX] string at #{off:#x} runs past data section"))?;
    // MUTF-8 uses at least one byte per UTF-16 code unit.
    if utf16_len as usize > rest.len() {
        return Err(format!(
            "[DEX] string at #{off:#x} length exceeds data section"
        ));
    }
    let nul = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| format!("[DEX] unterminated MUTF-8 string at #{off:#x}"))?;
    Ok((off as u64, decode_mutf8(&rest[..nul])))
}

fn parse_type_list(data: &[u8], h: &Header, off: u32, le: bool) -> Result<Vec<u32>, String> {
    if off == 0 {
        return Ok(Vec::new());
    }
    let head = data_span(data, h, off, 4, "type_list")?;
    let count = u32_at(head, 0, le);
    if count > MAX_IDS {
        return Err(format!(
            "[DEX] type_list count {count} exceeds cap {MAX_IDS}"
        ));
    }
    let len = 4usize
        .checked_add((count as usize).checked_mul(4).unwrap_or(usize::MAX))
        .ok_or_else(|| "[DEX] type_list size overflow".to_string())?;
    let body = data_span(data, h, off, len, "type_list")?;
    Ok((0..count as usize)
        .map(|i| u32_at(body, 4 + i * 4, le))
        .collect())
}

fn parse_tables(data: &[u8], h: &Header, le: bool) -> Result<Tables, String> {
    let mut t = Tables::default();

    let string_table = table(
        data,
        h,
        "string_ids",
        h.string_ids_size,
        h.string_ids_off,
        4,
    )?;
    for i in 0..h.string_ids_size as usize {
        let off = u32_at(string_table, i * 4, le);
        t.strings.push(parse_string_data(data, h, off)?);
    }

    let type_table = table(data, h, "type_ids", h.type_ids_size, h.type_ids_off, 4)?;
    for i in 0..h.type_ids_size as usize {
        let idx = u32_at(type_table, i * 4, le);
        let desc = t
            .str(idx)
            .ok_or_else(|| format!("[DEX] type_ids[{i}] -> invalid string_ids[{idx}]"))?;
        t.type_descs.push(desc.to_string());
    }

    let proto_table = table(data, h, "proto_ids", h.proto_ids_size, h.proto_ids_off, 12)?;
    for i in 0..h.proto_ids_size as usize {
        let rec = &proto_table[i * 12..i * 12 + 12];
        let shorty_idx = u32_at(rec, 0, le);
        let return_type_idx = u32_at(rec, 4, le);
        let parameters_off = u32_at(rec, 8, le);
        if t.str(shorty_idx).is_none() {
            return Err(format!(
                "[DEX] proto_ids[{i}] -> invalid string_ids[{shorty_idx}]"
            ));
        }
        if t.type_desc(return_type_idx).is_none() {
            return Err(format!(
                "[DEX] proto_ids[{i}] -> invalid type_ids[{return_type_idx}]"
            ));
        }
        let parameters = parse_type_list(data, h, parameters_off, le)?;
        for &p in &parameters {
            if t.type_desc(p).is_none() {
                return Err(format!(
                    "[DEX] proto_ids[{i}] -> invalid param type_ids[{p}]"
                ));
            }
        }
        t.protos.push(Proto {
            shorty_idx,
            return_type_idx,
            parameters,
        });
    }

    let field_table = table(data, h, "field_ids", h.field_ids_size, h.field_ids_off, 8)?;
    for i in 0..h.field_ids_size as usize {
        let rec = &field_table[i * 8..i * 8 + 8];
        let f = Field {
            class_idx: u16_at(rec, 0, le),
            type_idx: u16_at(rec, 2, le),
            name_idx: u32_at(rec, 4, le),
        };
        if t.type_desc(f.class_idx as u32).is_none()
            || t.type_desc(f.type_idx as u32).is_none()
            || t.str(f.name_idx).is_none()
        {
            return Err(format!("[DEX] field_ids[{i}] has out-of-range index"));
        }
        t.fields.push(f);
    }

    let method_table = table(
        data,
        h,
        "method_ids",
        h.method_ids_size,
        h.method_ids_off,
        8,
    )?;
    for i in 0..h.method_ids_size as usize {
        let rec = &method_table[i * 8..i * 8 + 8];
        let m = Method {
            class_idx: u16_at(rec, 0, le),
            proto_idx: u16_at(rec, 2, le),
            name_idx: u32_at(rec, 4, le),
        };
        if t.type_desc(m.class_idx as u32).is_none()
            || m.proto_idx as usize >= t.protos.len()
            || t.str(m.name_idx).is_none()
        {
            return Err(format!("[DEX] method_ids[{i}] has out-of-range index"));
        }
        t.methods.push(m);
    }

    let class_table = table(
        data,
        h,
        "class_defs",
        h.class_defs_size,
        h.class_defs_off,
        32,
    )?;
    for i in 0..h.class_defs_size as usize {
        let rec = &class_table[i * 32..i * 32 + 32];
        let class_idx = u32_at(rec, 0, le);
        let access_flags = u32_at(rec, 4, le);
        let superclass_idx = u32_at(rec, 8, le);
        let interfaces_off = u32_at(rec, 12, le);
        let source_file_idx = u32_at(rec, 16, le);
        let class_data_off = u32_at(rec, 24, le);
        if t.type_desc(class_idx).is_none() {
            return Err(format!(
                "[DEX] class_defs[{i}] -> invalid type_ids[{class_idx}]"
            ));
        }
        if superclass_idx != NO_INDEX && t.type_desc(superclass_idx).is_none() {
            return Err(format!(
                "[DEX] class_defs[{i}] -> invalid superclass type_ids[{superclass_idx}]"
            ));
        }
        if source_file_idx != NO_INDEX && t.str(source_file_idx).is_none() {
            return Err(format!(
                "[DEX] class_defs[{i}] -> invalid source string_ids[{source_file_idx}]"
            ));
        }
        let interfaces = parse_type_list(data, h, interfaces_off, le)?;
        for &iface in &interfaces {
            if t.type_desc(iface).is_none() {
                return Err(format!(
                    "[DEX] class_defs[{i}] -> invalid interface type_ids[{iface}]"
                ));
            }
        }
        if class_data_off != 0 {
            data_span(data, h, class_data_off, 1, "class_data")?;
        }
        t.class_defs.push(ClassDef {
            class_idx,
            access_flags,
            superclass_idx,
            interfaces,
            source_file_idx,
            class_data_off,
        });
    }
    Ok(t)
}

fn short_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_COMMENT_CHARS) + 2);
    let mut chars = s.chars();
    for ch in chars.by_ref().take(MAX_COMMENT_CHARS) {
        match ch {
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    format!("\"{out}\"")
}

fn annotate_dex_ref(ins: &mut Instruction, tables: &Tables) {
    let Some((_, hex)) = ins.operands.rsplit_once("#0x") else {
        return;
    };
    let Ok(idx) = u32::from_str_radix(hex, 16) else {
        return;
    };
    let note = match ins.mnemonic.as_str() {
        "const-string" | "const-string/jumbo" => {
            tables.str(idx).map(|s| format!("; {}", short_quote(s)))
        }
        m if matches!(
            m,
            "invoke-virtual"
                | "invoke-super"
                | "invoke-direct"
                | "invoke-static"
                | "invoke-interface"
                | "invoke-virtual/range"
                | "invoke-super/range"
                | "invoke-direct/range"
                | "invoke-static/range"
                | "invoke-interface/range"
        ) =>
        {
            tables
                .method_display(idx)
                .map(|(display, _)| format!("; {display}"))
        }
        m if m.starts_with("iget")
            || m.starts_with("iput")
            || m.starts_with("sget")
            || m.starts_with("sput") =>
        {
            tables.field_display(idx).map(|f| format!("; {f}"))
        }
        "const-class" | "check-cast" | "new-instance" | "new-array" | "instance-of" => {
            tables.type_name(idx).map(|t| format!("; {t}"))
        }
        _ => None,
    };
    if let Some(note) = note {
        ins.comment = Some(match ins.comment.take() {
            Some(existing) => format!("{existing} {note}"),
            None => note,
        });
    }
}

struct CodeStats {
    funcs: usize,
    truncated: bool,
    insns: usize,
    with_tries: usize,
    with_debug: usize,
    bad_debug: usize,
}

fn skip_fields(cur: &mut Cursor<'_>, count: u32) -> Result<(), String> {
    for _ in 0..count {
        cur.uleb128()?;
        cur.uleb128()?;
    }
    Ok(())
}

fn load_class_data(
    data: &[u8],
    h: &Header,
    le: bool,
    tables: &Tables,
    cd: &ClassDef,
    db: &mut Database,
    stats: &mut CodeStats,
) -> Result<(), String> {
    let hi = data_end(h);
    let mut cur = Cursor::new(data, cd.class_data_off as usize, hi);
    let static_fields = cur.uleb128()?;
    let instance_fields = cur.uleb128()?;
    let direct_methods = cur.uleb128()?;
    let virtual_methods = cur.uleb128()?;
    if static_fields > MAX_IDS
        || instance_fields > MAX_IDS
        || direct_methods > MAX_IDS
        || virtual_methods > MAX_IDS
    {
        return Err(format!(
            "[DEX] class_data at #{:x} has out-of-range counts",
            cd.class_data_off
        ));
    }
    skip_fields(&mut cur, static_fields)?;
    skip_fields(&mut cur, instance_fields)?;
    for count in [direct_methods, virtual_methods] {
        let mut method_idx = 0u32;
        for _ in 0..count {
            let diff = cur.uleb128()?;
            method_idx = method_idx
                .checked_add(diff)
                .ok_or_else(|| "[DEX] method_idx_diff overflow".to_string())?;
            if method_idx as usize >= tables.methods.len() {
                return Err(format!(
                    "[DEX] class_data at #{:x} -> invalid method_ids[{method_idx}]",
                    cd.class_data_off
                ));
            }
            let _access = cur.uleb128()?;
            let code_off = cur.uleb128()?;
            if code_off != 0 {
                // Resolve from the actual method index, not from stats.funcs.
                let (name, prototype) = tables
                    .method_display(method_idx)
                    .unwrap_or_else(|| ("method_?".to_string(), "method_?".to_string()));
                load_code_at(data, h, le, tables, code_off, name, prototype, db, stats)?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn load_code_at(
    data: &[u8],
    h: &Header,
    le: bool,
    tables: &Tables,
    code_off: u32,
    name: String,
    prototype: String,
    db: &mut Database,
    stats: &mut CodeStats,
) -> Result<(), String> {
    if stats.funcs >= MAX_FUNCTIONS {
        stats.truncated = true;
        return Ok(());
    }
    let head = data_span(data, h, code_off, 16, "code_item")?;
    let tries_size = u16_at(head, 6, le) as usize;
    let debug_info_off = u32_at(head, 8, le);
    let insns_size = u32_at(head, 12, le);
    if insns_size > MAX_INSNS_UNITS {
        return Err(format!(
            "[DEX] code_item at #{code_off:#x} insns_size {insns_size} exceeds cap {MAX_INSNS_UNITS}"
        ));
    }
    let insns_len = insns_size as usize * 2;
    let insns_off = (code_off as usize)
        .checked_add(16)
        .ok_or_else(|| "[DEX] code_item offset overflow".to_string())?;
    data_span(data, h, code_off, 16 + insns_len, "code_item insns")?;
    let insns = &data[insns_off..insns_off + insns_len];
    let mut instructions = crate::isa::dalvik::sweep(insns, insns_off as u64, true);
    for ins in &mut instructions {
        annotate_dex_ref(ins, tables);
    }
    stats.insns += instructions.len();
    if tries_size > 0 {
        stats.with_tries += 1;
    }
    if debug_info_off != 0 {
        if data_span(data, h, debug_info_off, 1, "debug_info").is_ok() {
            stats.with_debug += 1;
        } else {
            stats.bad_debug += 1;
        }
    }
    db.functions.push(Function {
        addr: insns_off as u64,
        end: (insns_off + insns_len) as u64,
        name,
        instructions,
        pseudo: Vec::new(),
        prototype,
        debug_locals: Vec::new(),
        library: None,
    });
    stats.funcs += 1;
    Ok(())
}

impl BinaryFormat for DexLoader {
    fn id(&self) -> &'static str {
        "dex"
    }
    fn name(&self) -> &'static str {
        "Dalvik Executable (DEX)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.len() >= 8
            && ((bytes[..4] == *MAGIC_DEX || bytes[..4] == *MAGIC_DEY) && bytes[7] == 0)
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if bytes.len() < HEADER_SIZE {
            return Err("truncated DEX header".into());
        }
        let magic = &bytes[..8];
        if magic[..4] != *MAGIC_DEX && magic[..4] != *MAGIC_DEY {
            return Err("not a DEX file (bad magic)".into());
        }
        let version = String::from_utf8_lossy(&magic[4..7]).into_owned();
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "classes.dex".into());
        let mut db = Database::new(&title, "Dalvik");
        db.path = path;
        db.isa = "dalvik".to_string();
        db.format = "dex".to_string();
        db.calling_convention = Some("Dalvik register machine".into());

        if magic[..4] == *MAGIC_DEY {
            db.load_messages.push(format!(
                "[DEX] optimized DEX (dey{version}, ODEX) detected but not parsed: \
                 ODEX header and auxiliary tables differ from plain DEX"
            ));
            db.load_messages
                .push("[DEX] entry left 0 (Dalvik has no ELF-style entry point)".into());
            return Ok(db);
        }
        if !SUPPORTED_VERSIONS.contains(&version.as_str()) {
            return Err(format!("unsupported DEX version '{version}'"));
        }

        let le = match bytes[0x28..0x2c].try_into().unwrap() {
            ENDIAN_LE => true,
            [0x12, 0x34, 0x56, 0x78] => {
                return Err(
                    "big-endian DEX endian_tag is unsupported by the Dalvik decoder".into(),
                );
            }
            raw => {
                return Err(format!(
                    "invalid DEX endian_tag {:02X} {:02X} {:02X} {:02X}",
                    raw[0], raw[1], raw[2], raw[3]
                ));
            }
        };
        let hdr = Header::parse(bytes, le);
        if hdr.header_size != HEADER_SIZE as u32 {
            return Err(format!(
                "unsupported DEX header_size {:#x} (expected {:#x})",
                hdr.header_size, HEADER_SIZE
            ));
        }
        let file_size = hdr.file_size as usize;
        if file_size < HEADER_SIZE || file_size > bytes.len() {
            return Err(format!(
                "DEX file_size {} is out of bounds (input has {} bytes)",
                file_size,
                bytes.len()
            ));
        }
        if file_size > MAX_FILE_SIZE {
            return Err(format!(
                "DEX file_size {} exceeds {} byte cap",
                file_size, MAX_FILE_SIZE
            ));
        }
        let data = &bytes[..file_size];
        if hdr.data_size > MAX_DATA_SIZE {
            return Err(format!(
                "DEX data_size {} exceeds {} byte cap",
                hdr.data_size, MAX_DATA_SIZE
            ));
        }
        if hdr.data_size > 0 && (hdr.data_off as usize) < HEADER_SIZE {
            return Err(format!("DEX data_off {:#x} overlaps header", hdr.data_off));
        }
        if hdr.data_size > 0
            && (hdr.data_off as usize)
                .checked_add(hdr.data_size as usize)
                .is_none_or(|end| end > file_size)
        {
            return Err("DEX data section extends past end of file".into());
        }
        if hdr.link_size > 0
            && (hdr.link_off as usize)
                .checked_add(hdr.link_size as usize)
                .is_none_or(|end| end > file_size)
        {
            return Err("DEX link section extends past end of file".into());
        }

        // DEX checksum is the Adler-32 of everything after the checksum field.
        let checksum = crate::unpackers::deflate::adler32(&data[12..file_size]);
        if hdr.checksum != 0 && hdr.checksum != checksum {
            db.load_messages.push(format!(
                "[DEX] header checksum mismatch: header {:#010x}, computed {checksum:#010x}",
                hdr.checksum
            ));
        }

        db.segments
            .push(segment("DEX", 0, data.to_vec(), 0, true, false));
        if bytes.len() > file_size {
            db.load_messages.push(format!(
                "[DEX] ignoring {} trailing byte(s) past file_size",
                bytes.len() - file_size
            ));
        }
        if hdr.link_size > 0 {
            db.load_messages.push(format!(
                "[DEX] link section ({} bytes at #{:#x}) skipped",
                hdr.link_size, hdr.link_off
            ));
        }

        let tables = parse_tables(data, &hdr, le)?;
        for (addr, text) in &tables.strings {
            db.strings.push(DataString {
                addr: *addr,
                text: text.clone(),
                kind: StringKind::C,
                ..Default::default()
            });
        }

        for (i, cd) in tables.class_defs.iter().enumerate() {
            let cls = tables.type_desc(cd.class_idx).unwrap_or("?");
            let sup = if cd.superclass_idx == NO_INDEX {
                "none".to_string()
            } else {
                tables
                    .type_desc(cd.superclass_idx)
                    .unwrap_or("?")
                    .to_string()
            };
            let src = if cd.source_file_idx == NO_INDEX {
                None
            } else {
                tables.str(cd.source_file_idx)
            };
            if i < MAX_CLASS_MESSAGES {
                db.load_messages.push(format!(
                    "[DEX] class {cls} extends {sup} (flags {}, {} interface(s), source {})",
                    access_flags(cd.access_flags),
                    cd.interfaces.len(),
                    src.unwrap_or("?")
                ));
            } else if i == MAX_CLASS_MESSAGES {
                db.load_messages.push(format!(
                    "[DEX] ... {} more class_def entries",
                    tables.class_defs.len() - i
                ));
            }
        }

        let mut stats = CodeStats {
            funcs: 0,
            truncated: false,
            insns: 0,
            with_tries: 0,
            with_debug: 0,
            bad_debug: 0,
        };
        for cd in &tables.class_defs {
            if cd.class_data_off == 0 {
                continue;
            }
            if let Err(e) = load_class_data(data, &hdr, le, &tables, cd, &mut db, &mut stats) {
                db.load_messages.push(format!("[DEX] {e}"));
            }
        }

        db.load_messages.push(format!(
            "[DEX] version {version}, {} classes, {} methods, {} strings",
            tables.class_defs.len(),
            tables.methods.len(),
            tables.strings.len()
        ));
        db.load_messages.push(format!(
            "[DEX] {} code item(s) disassembled with dalvik sweep ({} instructions); \
             function addresses are insns file offsets, base 0",
            stats.funcs, stats.insns
        ));
        if stats.truncated {
            db.load_messages.push(format!(
                "[DEX] function list truncated at cap {MAX_FUNCTIONS}"
            ));
        }
        db.load_messages.push(format!(
            "[DEX] debug_info local variables/line numbers not parsed ({} code item(s) carry debug_info_off, {} invalid)",
            stats.with_debug, stats.bad_debug
        ));
        if stats.with_tries > 0 {
            db.load_messages.push(format!(
                "[DEX] {} code item(s) have try/catch exception tables (not parsed)",
                stats.with_tries
            ));
        }
        db.load_messages.push(
            "[DEX] entry left 0 (Dalvik has no ELF-style entry; the runtime invokes <clinit>/main)"
                .into(),
        );
        Ok(db)
    }
}
