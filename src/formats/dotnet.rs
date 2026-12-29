//! .NET PE (CLR/ECMA-335) loader.
//! Detects PE files with a CLR data directory, parses minimal metadata,
//! disassembles CIL method bodies, and creates functions per method.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, Import};
use std::path::PathBuf;

pub struct DotNetLoader;

/// Cap on zero-padding past a section's raw data (see pe.rs).
const MAX_ZERO_PAD_BYTES: usize = 16 * 1024 * 1024;

fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}
#[derive(Clone)]
struct Sec {
    va: u64,
    vsize: u64,
    raw_ptr: u64,
    raw_size: u64,
}

fn rva_to_off(secs: &[Sec], rva: u64) -> Option<usize> {
    for s in secs {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.va && rva < s.va + span {
            let off = s.raw_ptr + (rva - s.va);
            return Some(off as usize);
        }
    }
    None
}

#[derive(Clone, Default)]
struct Stream {
    off: usize,
    size: usize,
}

#[derive(Clone)]
struct Metadata {
    strings: Vec<u8>,
    us: Vec<u8>,
    blob: Vec<u8>,
    tables: Vec<u8>,
    strings_heap_wide: bool, // not used, strings are indexed by offset
    guid_heap_wide: bool,
    blob_heap_wide: bool,
    // table schema
    table_rows: [u32; 64],
    table_present: [bool; 64],
}

impl Default for Metadata {
    fn default() -> Self {
        Self {
            strings: Vec::new(),
            us: Vec::new(),
            blob: Vec::new(),
            tables: Vec::new(),
            strings_heap_wide: false,
            guid_heap_wide: false,
            blob_heap_wide: false,
            table_rows: [0; 64],
            table_present: [false; 64],
        }
    }
}

impl Metadata {
    fn str(&self, idx: u32) -> String {
        heap_string(&self.strings, idx)
    }
    fn blob(&self, idx: u32) -> Option<&[u8]> {
        let i = idx as usize;
        if i == 0 || i >= self.blob.len() {
            return None;
        }
        let (len, nbytes) = decode_blob_len(&self.blob, i)?;
        let start = i + nbytes;
        let end = start.checked_add(len)?;
        self.blob.get(start..end)
    }
}

/// The NUL-terminated UTF-8 string at byte offset `idx` in a `#Strings`
/// heap; an offset past the heap end (or the reserved offset 0, whose
/// first byte is NUL) yields an empty string.
pub fn heap_string(heap: &[u8], idx: u32) -> String {
    let i = idx as usize;
    if i >= heap.len() {
        return String::new();
    }
    let s = &heap[i..];
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    String::from_utf8_lossy(&s[..end]).into_owned()
}

fn decode_blob_len(bytes: &[u8], off: usize) -> Option<(usize, usize)> {
    let b0 = *bytes.get(off)?;
    if b0 & 0x80 == 0 {
        Some(((b0 & 0x7F) as usize, 1))
    } else if b0 & 0xC0 == 0x80 {
        let b1 = *bytes.get(off + 1)?;
        Some((((b0 as usize & 0x3F) << 8) | b1 as usize, 2))
    } else if b0 & 0xE0 == 0xC0 {
        let b1 = *bytes.get(off + 1)? as usize;
        let b2 = *bytes.get(off + 2)? as usize;
        let b3 = *bytes.get(off + 3)? as usize;
        Some((
            ((b0 as usize & 0x1F) << 24) | (b1 << 16) | (b2 << 8) | b3,
            4,
        ))
    } else {
        None
    }
}

/// `Database::debug_sections` name under which the loader stores the raw
/// `#US` heap, so the CIL frontend (`decompilers::cil::decompile_cil`,
/// which receives only the `Database`) can resolve `ldstr` tokens.
pub const US_HEAP_SECTION: &str = "#US";

/// Parse one `#US` user-string entry at byte offset `idx` in the heap
/// (ECMA-335 II.24.2.4): a compressed unsigned byte length, then that many
/// bytes of UTF-16LE followed by one trailing byte (0x00), counted in the
/// length, so well-formed entries have an odd length. Offset 0 is the
/// reserved empty slot and never resolves. Lengths that run past the heap
/// end, and offsets inside a malformed entry, yield `None`.
pub fn parse_user_string(heap: &[u8], idx: u32) -> Option<String> {
    let i = idx as usize;
    if i == 0 || i >= heap.len() {
        return None;
    }
    let (len, nbytes) = decode_blob_len(heap, i)?;
    let start = i.checked_add(nbytes)?;
    let end = start.checked_add(len)?;
    let data = heap.get(start..end)?;
    // Drop the trailing byte on odd lengths; tolerate producers that omit
    // it (even length) by decoding the whole payload.
    let payload = if data.len() % 2 == 1 {
        &data[..data.len() - 1]
    } else {
        data
    };
    let u16s: Vec<u16> = payload
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&u16s))
}

/// Resolve an `ldstr` token (`0x70xxxxxx`, where `xxxxxx` is the byte
/// offset into the `#US` heap) against a parsed heap. Tokens from other
/// tables, the reserved offset 0, and out-of-range offsets yield `None`.
pub fn user_string(heap: &[u8], token: u32) -> Option<String> {
    if token >> 24 != 0x70 {
        return None;
    }
    parse_user_string(heap, token & 0x00FF_FFFF)
}

/// Every entry of a `#US` heap as `(byte offset, text)`, walked in heap
/// order (offset 0 is the reserved byte; entries are packed back to back).
/// Stops at the first truncated or undecodable entry.
pub fn user_strings(heap: &[u8]) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut off = 1usize;
    while off < heap.len() {
        let Some((len, nbytes)) = decode_blob_len(heap, off) else {
            break;
        };
        let Some(end) = off.checked_add(nbytes).and_then(|s| s.checked_add(len)) else {
            break;
        };
        if end > heap.len() {
            break;
        }
        if let Some(s) = parse_user_string(heap, off as u32) {
            out.push((off as u32, s));
        }
        off = end; // nbytes >= 1, so this always advances
    }
    out
}

/// A user string as a quoted C# literal, escaping the characters that
/// would end or corrupt the literal (mirrors `pattern::quote_c`).
pub fn quote_user_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `Database::debug_sections` name under which the loader stores the
/// encoded exception-handler clauses of every method, so the CIL
/// frontend (`decompilers::cil::decompile_cil`, which receives only the
/// `Database`) can lift `try`/`catch`/`finally` blocks. Encoding: a
/// sequence of per-method records — function address (`u64` LE), clause
/// count (`u32` LE), then per clause: flags (`u16` LE), try offset, try
/// length, handler offset, handler length and class token / filter
/// offset (each `u32` LE), catch-type length (`u16` LE, `0xFFFF` when
/// the clause has no resolved type) and that many UTF-8 bytes.
pub const EH_CLAUSES_SECTION: &str = "#EH";

/// One CIL exception-handling clause (ECMA-335 II.25.4.6), with offsets
/// relative to the start of the method code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EhClause {
    /// `CorExceptionFlag`: 0 = typed catch, 1 = filter, 2 = finally,
    /// 4 = fault.
    pub flags: u16,
    pub try_offset: u32,
    pub try_length: u32,
    pub handler_offset: u32,
    pub handler_length: u32,
    /// Class token for typed catches, filter code offset for filter
    /// clauses; meaningless for finally/fault clauses.
    pub token_or_filter_offset: u32,
    /// Catch type resolved against the metadata by the loader; `None`
    /// for clauses straight from `parse_eh_clauses` and for
    /// finally/fault/filter clauses.
    pub catch_type: Option<String>,
}

impl EhClause {
    pub fn is_catch(&self) -> bool {
        self.flags == 0
    }
    pub fn is_filter(&self) -> bool {
        self.flags == 1
    }
    pub fn is_finally(&self) -> bool {
        self.flags == 2
    }
    pub fn is_fault(&self) -> bool {
        self.flags == 4
    }
    pub fn try_end(&self) -> u32 {
        self.try_offset.saturating_add(self.try_length)
    }
    pub fn handler_end(&self) -> u32 {
        self.handler_offset.saturating_add(self.handler_length)
    }
}

/// Parse the exception-handling clauses of one method body: the bytes
/// stored at the MethodDef RVA, starting at the method header. Only fat
/// headers can carry extra sections (MoreSects, ECMA-335 II.25.4.3);
/// tiny headers, fat headers without MoreSects, truncated sections and
/// clauses with an unknown flag or a range outside the code yield no
/// clause for the offending part. Section headers are always 4 bytes
/// (II.25.4.5): kind byte (bit0 EH table, bit6 fat format, bit7 more
/// sections), then the data size counting the header — one byte for
/// small sections (12-byte clauses), a 24-bit little-endian value for
/// fat sections (24-byte clauses).
pub fn parse_eh_clauses(method_body: &[u8]) -> Vec<EhClause> {
    let mut out = Vec::new();
    let Some(b0) = method_body.first().copied() else {
        return out;
    };
    if b0 & 0x3 != 3 {
        return out; // tiny (or invalid) header: no extra sections
    }
    let Some(flags_and_size) = rd16(method_body, 0) else {
        return out;
    };
    if flags_and_size & 0x08 == 0 {
        return out; // MoreSects clear: no extra sections follow the code
    }
    let header_size = ((flags_and_size >> 12) & 0xF) as usize * 4;
    if header_size < 12 {
        return out;
    }
    let Some(code_size) = rd32(method_body, 4) else {
        return out;
    };
    // Extra sections begin at the next 4-byte boundary after the code,
    // counted from the start of the method body.
    let Some(mut section_off) = header_size
        .checked_add(code_size as usize)
        .map(|end| (end + 3) & !3)
    else {
        return out;
    };
    loop {
        let Some(kind) = method_body.get(section_off).copied() else {
            break;
        };
        let is_fat = kind & 0x40 != 0;
        let data_size = if is_fat {
            let lo = method_body.get(section_off + 1).copied().unwrap_or(0) as usize;
            let mid = method_body.get(section_off + 2).copied().unwrap_or(0) as usize;
            let hi = method_body.get(section_off + 3).copied().unwrap_or(0) as usize;
            lo | (mid << 8) | (hi << 16)
        } else {
            method_body.get(section_off + 1).copied().unwrap_or(0) as usize
        };
        if data_size < 4 {
            break;
        }
        let Some(section_end) = section_off.checked_add(data_size) else {
            break;
        };
        if section_end > method_body.len() {
            break;
        }
        if kind & 0x01 != 0 {
            // EH table (bit0; bit1 is the reserved OptIL flag, ignored).
            let clause_size = if is_fat { 24usize } else { 12usize };
            if (data_size - 4) % clause_size == 0 {
                let mut p = section_off + 4;
                while p + clause_size <= section_end {
                    if let Some(clause) = read_eh_clause(method_body, p, is_fat, code_size) {
                        out.push(clause);
                    }
                    p += clause_size;
                }
            }
        }
        if kind & 0x80 == 0 {
            break; // this section's MoreSects bit is clear: chain ends
        }
        section_off = (section_end + 3) & !3;
    }
    out
}

fn read_eh_clause(
    method_body: &[u8],
    off: usize,
    is_fat: bool,
    code_size: u32,
) -> Option<EhClause> {
    let clause = if is_fat {
        // Flags u32 (low 16 bits), then five u32 fields.
        EhClause {
            flags: (rd32(method_body, off)? & 0xFFFF) as u16,
            try_offset: rd32(method_body, off + 4)?,
            try_length: rd32(method_body, off + 8)?,
            handler_offset: rd32(method_body, off + 12)?,
            handler_length: rd32(method_body, off + 16)?,
            token_or_filter_offset: rd32(method_body, off + 20)?,
            catch_type: None,
        }
    } else {
        // Flags u16, try offset u16, try length u8, handler offset u16,
        // handler length u8, class token / filter offset u32.
        EhClause {
            flags: rd16(method_body, off)?,
            try_offset: rd16(method_body, off + 2)? as u32,
            try_length: *method_body.get(off + 4)? as u32,
            handler_offset: rd16(method_body, off + 5)? as u32,
            handler_length: *method_body.get(off + 7)? as u32,
            token_or_filter_offset: rd32(method_body, off + 8)?,
            catch_type: None,
        }
    };
    if !matches!(clause.flags, 0 | 1 | 2 | 4) {
        return None;
    }
    let within = |start: u32, len: u32| {
        len > 0 && (start as u64).saturating_add(len as u64) <= code_size as u64
    };
    if !within(clause.try_offset, clause.try_length)
        || !within(clause.handler_offset, clause.handler_length)
    {
        return None;
    }
    Some(clause)
}

/// Append the encoded clauses of one method to an `#EH` section image
/// (see [`EH_CLAUSES_SECTION`]).
pub fn encode_eh_record(section: &mut Vec<u8>, func_addr: u64, clauses: &[EhClause]) {
    section.extend_from_slice(&func_addr.to_le_bytes());
    section.extend_from_slice(&(clauses.len() as u32).to_le_bytes());
    for clause in clauses {
        section.extend_from_slice(&clause.flags.to_le_bytes());
        for value in [
            clause.try_offset,
            clause.try_length,
            clause.handler_offset,
            clause.handler_length,
            clause.token_or_filter_offset,
        ] {
            section.extend_from_slice(&value.to_le_bytes());
        }
        match &clause.catch_type {
            Some(name) => {
                section.extend_from_slice(&(name.len() as u16).to_le_bytes());
                section.extend_from_slice(name.as_bytes());
            }
            None => section.extend_from_slice(&0xFFFFu16.to_le_bytes()),
        }
    }
}

/// Decode the clauses stored for `func_addr` in an `#EH` section image
/// (see [`EH_CLAUSES_SECTION`]); empty when the method stored none or
/// the image is truncated before its record.
pub fn eh_clauses_for_section(section: &[u8], func_addr: u64) -> Vec<EhClause> {
    let mut p = 0usize;
    while p + 12 <= section.len() {
        let (Some(addr), Some(count)) = (rd64(section, p), rd32(section, p + 8)) else {
            break;
        };
        p += 12;
        let mut clauses = Vec::new();
        let mut complete = true;
        for _ in 0..count {
            let Some(flags) = rd16(section, p) else {
                complete = false;
                break;
            };
            let fields: Option<Vec<u32>> = (0..5).map(|i| rd32(section, p + 2 + i * 4)).collect();
            let Some(fields) = fields else {
                complete = false;
                break;
            };
            p += 22;
            let Some(name_len) = rd16(section, p) else {
                complete = false;
                break;
            };
            p += 2;
            let catch_type = if name_len == 0xFFFF {
                None
            } else {
                let Some(bytes) = section.get(p..p + name_len as usize) else {
                    complete = false;
                    break;
                };
                p += name_len as usize;
                Some(String::from_utf8_lossy(bytes).into_owned())
            };
            clauses.push(EhClause {
                flags,
                try_offset: fields[0],
                try_length: fields[1],
                handler_offset: fields[2],
                handler_length: fields[3],
                token_or_filter_offset: fields[4],
                catch_type,
            });
        }
        if !complete {
            break;
        }
        if addr == func_addr {
            return clauses;
        }
    }
    Vec::new()
}

/// Cap on the `[dotnet] P/Invoke:` load messages; the resolved imports
/// themselves are all kept in `Database::imports`.
const MAX_PINVOKE_LINES: usize = 64;

/// One raw ImplMap row (ECMA-335 II.22.22, table 0x1C): the
/// `MappingFlags` bitmask (II.23.1.8), the member the mapping applies
/// to, the name exported by the unmanaged module, and that module.
/// The two index columns are stored unresolved; `PinvokeImport` is the
/// resolved form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImplMapRow {
    pub mapping_flags: u16,
    /// `MemberForwarded` coded index (1 tag bit, II.24.2.6): tag 0 is
    /// a Field row, tag 1 a MethodDef row; the row number is the value
    /// shifted out of the low bit.
    pub member_forwarded: u32,
    /// Byte offset into the `#Strings` heap; 0 means "use the member
    /// name".
    pub import_name: u32,
    /// Simple (not coded) index into the ModuleRef table (0x1A), whose
    /// row is the module's `#Strings` name.
    pub import_scope: u32,
}

impl ImplMapRow {
    pub fn member_row(&self) -> u32 {
        self.member_forwarded >> 1
    }
    pub fn member_is_method(&self) -> bool {
        self.member_forwarded & 1 != 0
    }
}

/// Parse one ImplMap row from its leading bytes (ECMA-335 II.22.22):
/// `MappingFlags` u16, `MemberForwarded` coded index, `ImportName`
/// string-heap index, `ImportScope` ModuleRef index. The `*_wide`
/// flags say whether each index column is 4 bytes rather than 2
/// (II.24.2.6). A row shorter than its columns yields `None`.
pub fn parse_implmap_row(
    row: &[u8],
    member_forwarded_wide: bool,
    strings_wide: bool,
    import_scope_wide: bool,
) -> Option<ImplMapRow> {
    let read_index = |off: usize, wide: bool| -> Option<u32> {
        if wide {
            rd32(row, off)
        } else {
            rd16(row, off).map(u32::from)
        }
    };
    let mapping_flags = rd16(row, 0)?;
    let member_forwarded = read_index(2, member_forwarded_wide)?;
    let name_off = 2 + if member_forwarded_wide { 4 } else { 2 };
    let import_name = read_index(name_off, strings_wide)?;
    let scope_off = name_off + if strings_wide { 4 } else { 2 };
    let import_scope = read_index(scope_off, import_scope_wide)?;
    Some(ImplMapRow {
        mapping_flags,
        member_forwarded,
        import_name,
        import_scope,
    })
}

/// The `PInvokeAttributes` bits of `flags` (ECMA-335 II.23.1.8) as a
/// comma-separated name list: always the character set, plus
/// `NoMangle`, `BestFit*`, `SupportsLastError`, the calling
/// convention and `ThrowOnUnmappableChar*` when set (an unlisted
/// calling-convention value renders as its hex value).
pub fn pinvoke_flags_description(flags: u16) -> String {
    let mut parts: Vec<String> = Vec::new();
    if flags & 0x0001 != 0 {
        parts.push("NoMangle".to_string());
    }
    parts.push(
        match flags & 0x0006 {
            0x0002 => "CharSetAnsi",
            0x0004 => "CharSetUnicode",
            0x0006 => "CharSetAuto",
            _ => "CharSetNotSpec",
        }
        .to_string(),
    );
    match flags & 0x0030 {
        0x0010 => parts.push("BestFitEnabled".to_string()),
        0x0020 => parts.push("BestFitDisabled".to_string()),
        _ => {}
    }
    if flags & 0x0040 != 0 {
        parts.push("SupportsLastError".to_string());
    }
    match flags & 0x0700 {
        0x0100 => parts.push("CallConvWinapi".to_string()),
        0x0200 => parts.push("CallConvCdecl".to_string()),
        0x0300 => parts.push("CallConvStdcall".to_string()),
        0x0400 => parts.push("CallConvThiscall".to_string()),
        0x0500 => parts.push("CallConvFastcall".to_string()),
        0 => {}
        other => parts.push(format!("CallConv0x{other:04X}")),
    }
    match flags & 0x3000 {
        0x1000 => parts.push("ThrowOnUnmappableCharEnabled".to_string()),
        0x2000 => parts.push("ThrowOnUnmappableCharDisabled".to_string()),
        _ => {}
    }
    parts.join(", ")
}

/// One P/Invoke import with its ImplMap row resolved against the
/// metadata: the forwarded managed method (if a MethodDef), the
/// exported unmanaged name, and the module exporting it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinvokeImport {
    pub mapping_flags: u16,
    /// Row of the forwarded member (MethodDef or Field); 0 when the
    /// coded index named no usable row.
    pub member_row: u32,
    pub member_is_method: bool,
    /// `Owner.Name` of the forwarded MethodDef, empty when unresolved
    /// (or when the member is a field, which ECMA-335 II.22.22 notes
    /// never occurs in practice).
    pub method_name: String,
    /// The `ImportName` string as stored; empty means the member name
    /// is exported.
    pub import_name: String,
    /// ModuleRef name from `ImportScope`; empty when unresolved.
    pub module_name: String,
    pub module_ref_row: u32,
}

impl PinvokeImport {
    /// The exported unmanaged name: `ImportName` when stored, else the
    /// bare forwarded method name, else a `member_<row>` placeholder.
    pub fn effective_import_name(&self) -> String {
        if !self.import_name.is_empty() {
            return self.import_name.clone();
        }
        if !self.method_name.is_empty() {
            return self
                .method_name
                .rsplit('.')
                .next()
                .unwrap_or(&self.method_name)
                .to_string();
        }
        format!("member_{}", self.member_row)
    }

    /// `<module>!<name>` when the module resolved, else just the name;
    /// this is the name stored in `Database::imports`.
    pub fn import_display_name(&self) -> String {
        let name = self.effective_import_name();
        if self.module_name.is_empty() {
            name
        } else {
            format!("{}!{}", self.module_name, name)
        }
    }

    /// The loader's load message for this import.
    pub fn line(&self) -> String {
        let method = if self.method_name.is_empty() {
            format!("member_{}", self.member_row)
        } else {
            self.method_name.clone()
        };
        format!(
            "[dotnet] P/Invoke: {} -> {} ({})",
            method,
            self.import_display_name(),
            pinvoke_flags_description(self.mapping_flags)
        )
    }
}

/// Cap on the assembly references named in the `[dotnet] references:`
/// load message; any beyond the cap are counted, not named.
pub const MAX_ASSEMBLYREF_SUMMARY: usize = 32;

/// One raw AssemblyRef row (ECMA-335 II.22.21, table 0x23): the
/// referenced assembly's version and flags, its public key or token
/// blob, its simple name and culture, and the hash of the referencing
/// assembly. The four index columns are stored unresolved; see
/// [`AssemblyReference`] for the resolved form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssemblyRefRow {
    pub major_version: u16,
    pub minor_version: u16,
    pub build_number: u16,
    pub revision_number: u16,
    pub flags: u32,
    /// `#Blob` index of `PublicKeyOrToken`.
    pub public_key_or_token: u32,
    /// `#Strings` index of the assembly's simple name.
    pub name: u32,
    /// `#Strings` index of the culture (0 = neutral culture).
    pub culture: u32,
    /// `#Blob` index of `HashValue`.
    pub hash_value: u32,
}

/// Parse one AssemblyRef row from its leading bytes (ECMA-335
/// II.22.21): `MajorVersion`, `MinorVersion`, `BuildNumber` and
/// `RevisionNumber` (u16 each), `Flags` (u32), `PublicKeyOrToken`
/// (blob-heap index), `Name` and `Culture` (string-heap indexes) and
/// `HashValue` (blob-heap index). The row carries no coded or simple
/// table index, so the `*_wide` flags — whether each heap index is
/// 4 bytes rather than 2 (II.24.2.6) — are the only width inputs.
/// That is exactly `table_row_size(0x23)`: `2+2+2+2+4+b+s+s+b`
/// (20 bytes narrow, 28 with both heaps wide). A row shorter than
/// its columns yields `None`.
pub fn parse_assemblyref_row(
    row: &[u8],
    strings_wide: bool,
    blob_wide: bool,
) -> Option<AssemblyRefRow> {
    let read_index = |off: usize, wide: bool| -> Option<u32> {
        if wide {
            rd32(row, off)
        } else {
            rd16(row, off).map(u32::from)
        }
    };
    let major_version = rd16(row, 0)?;
    let minor_version = rd16(row, 2)?;
    let build_number = rd16(row, 4)?;
    let revision_number = rd16(row, 6)?;
    let flags = rd32(row, 8)?;
    let mut off = 12usize;
    let public_key_or_token = read_index(off, blob_wide)?;
    off += if blob_wide { 4 } else { 2 };
    let name = read_index(off, strings_wide)?;
    off += if strings_wide { 4 } else { 2 };
    let culture = read_index(off, strings_wide)?;
    off += if strings_wide { 4 } else { 2 };
    let hash_value = read_index(off, blob_wide)?;
    Some(AssemblyRefRow {
        major_version,
        minor_version,
        build_number,
        revision_number,
        flags,
        public_key_or_token,
        name,
        culture,
        hash_value,
    })
}

/// One AssemblyRef row resolved against the metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssemblyReference {
    /// 1-based AssemblyRef row number.
    pub row: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub build_number: u16,
    pub revision_number: u16,
    pub flags: u32,
    /// Assembly simple name; empty when the `#Strings` index did not
    /// resolve.
    pub name: String,
    /// Culture name; empty for the neutral culture (index 0).
    pub culture: String,
    /// `PublicKeyOrToken` blob bytes; empty when the blob index did
    /// not resolve.
    pub public_key_or_token: Vec<u8>,
    /// `HashValue` blob bytes; empty when unresolved.
    pub hash_value: Vec<u8>,
}

impl AssemblyReference {
    /// `Major.Minor.Build.Revision` (II.22.21), always four parts.
    pub fn version(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.major_version, self.minor_version, self.build_number, self.revision_number
        )
    }

    /// Hex of the stored public key token, when the blob is one.
    ///
    /// In an AssemblyRef row the `PublicKeyOrToken` blob normally
    /// holds the already-derived 8-byte token, so its bytes in stored
    /// order are the token (e.g. `b77a5c561934e089`). A longer blob
    /// is a full public key, whose token is derived from its SHA-1
    /// hash rather than stored; slicing its first or last 8 bytes
    /// would fabricate a token, so longer blobs — and empty or short
    /// ones — yield `None` here while the raw bytes stay available in
    /// `public_key_or_token`.
    pub fn public_key_token_hex(&self) -> Option<String> {
        if self.public_key_or_token.len() == 8 {
            Some(
                self.public_key_or_token
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            )
        } else {
            None
        }
    }

    /// This reference as one entry of the `[dotnet] references:`
    /// summary: name (or `assemblyref_<row>`), the version when any
    /// component is non-zero, `[culture]` when non-empty, and the
    /// token or the key size.
    pub fn describe(&self) -> String {
        let mut out = if self.name.is_empty() {
            format!("assemblyref_{}", self.row)
        } else {
            self.name.clone()
        };
        if self.major_version != 0
            || self.minor_version != 0
            || self.build_number != 0
            || self.revision_number != 0
        {
            out.push(' ');
            out.push_str(&self.version());
        }
        if !self.culture.is_empty() {
            out.push_str(&format!(" [{}]", self.culture));
        }
        match self.public_key_token_hex() {
            Some(token) => out.push_str(&format!(" (token {token})")),
            None if !self.public_key_or_token.is_empty() => {
                out.push_str(&format!(" (pubkey {}B)", self.public_key_or_token.len()))
            }
            None => {}
        }
        out
    }
}

/// The `[dotnet] references:` load message for `refs`, naming at most
/// [`MAX_ASSEMBLYREF_SUMMARY`] of them and counting the rest; `None`
/// when there are no references. AssemblyRefs surface only here, as
/// messages: an assembly name is an identity, not a symbol with a
/// callable address, so — unlike P/Invoke imports — it earns no
/// `Database::imports` entry.
pub fn assembly_reference_summary(refs: &[AssemblyReference]) -> Option<String> {
    if refs.is_empty() {
        return None;
    }
    let shown = refs.len().min(MAX_ASSEMBLYREF_SUMMARY);
    let mut out = String::from("[dotnet] references: ");
    out.push_str(
        &refs[..shown]
            .iter()
            .map(|r| r.describe())
            .collect::<Vec<_>>()
            .join(", "),
    );
    if refs.len() > shown {
        out.push_str(&format!(" (+{} more)", refs.len() - shown));
    }
    Some(out)
}

fn heap_idx(wide: bool) -> usize {
    if wide { 4 } else { 2 }
}

fn coded_size(tag_bits: u8, refs: &[u32]) -> usize {
    let max = refs.iter().copied().max().unwrap_or(0);
    let limit = 0xFFFFu32 >> tag_bits;
    if max > limit { 4 } else { 2 }
}

fn rows(md: &Metadata, id: usize) -> u32 {
    if id < 64 && md.table_present[id] {
        md.table_rows[id]
    } else {
        0
    }
}

fn coded_type_def_or_ref(md: &Metadata) -> usize {
    coded_size(2, &[rows(md, 2), rows(md, 1), rows(md, 27)])
}
fn coded_has_constant(md: &Metadata) -> usize {
    coded_size(2, &[rows(md, 4), rows(md, 8), rows(md, 23)])
}
fn coded_has_custom_attr(md: &Metadata) -> usize {
    coded_size(
        5,
        &[
            rows(md, 0),
            rows(md, 1),
            rows(md, 2),
            rows(md, 4),
            rows(md, 6),
            rows(md, 8),
            rows(md, 9),
            rows(md, 10),
            rows(md, 12),
            rows(md, 14),
            rows(md, 17),
            rows(md, 18),
            rows(md, 19),
            rows(md, 20),
            rows(md, 21),
            rows(md, 23),
            rows(md, 26),
            rows(md, 27),
            rows(md, 32),
            rows(md, 35),
            rows(md, 38),
            rows(md, 39),
        ],
    )
}
fn coded_has_field_marshal(md: &Metadata) -> usize {
    coded_size(1, &[rows(md, 4), rows(md, 8)])
}
fn coded_has_decl_security(md: &Metadata) -> usize {
    coded_size(2, &[rows(md, 2), rows(md, 6), rows(md, 32)])
}
fn coded_member_ref_parent(md: &Metadata) -> usize {
    coded_size(
        3,
        &[
            rows(md, 2),
            rows(md, 1),
            rows(md, 26),
            rows(md, 6),
            rows(md, 27),
        ],
    )
}
fn coded_has_semantics(md: &Metadata) -> usize {
    coded_size(1, &[rows(md, 20), rows(md, 23)])
}
fn coded_method_def_or_ref(md: &Metadata) -> usize {
    coded_size(1, &[rows(md, 6), rows(md, 10)])
}
/// MemberForwarded coded index (1 bit): Field tag 0, MethodDef tag 1.
fn coded_member_forwarded(md: &Metadata) -> usize {
    coded_size(1, &[rows(md, 4), rows(md, 6)])
}
fn coded_implementation(md: &Metadata) -> usize {
    coded_size(2, &[rows(md, 38), rows(md, 35), rows(md, 39)])
}
fn coded_custom_attr_type(md: &Metadata) -> usize {
    coded_size(3, &[rows(md, 6), rows(md, 10)])
}
fn coded_resolution_scope(md: &Metadata) -> usize {
    coded_size(2, &[rows(md, 0), rows(md, 26), rows(md, 35), rows(md, 1)])
}
fn coded_type_or_method_def(md: &Metadata) -> usize {
    coded_size(1, &[rows(md, 2), rows(md, 6)])
}

fn table_row_size(table_id: usize, md: &Metadata) -> Option<usize> {
    let s = heap_idx(md.strings_heap_wide);
    let g = heap_idx(md.guid_heap_wide);
    let b = heap_idx(md.blob_heap_wide);
    let tdor = coded_type_def_or_ref(md);
    let has_const = coded_has_constant(md);
    let has_ca = coded_has_custom_attr(md);
    let has_fm = coded_has_field_marshal(md);
    let has_ds = coded_has_decl_security(md);
    let mrp = coded_member_ref_parent(md);
    let has_sem = coded_has_semantics(md);
    let mdor = coded_method_def_or_ref(md);
    let mfwd = coded_member_forwarded(md);
    let impl_ = coded_implementation(md);
    let _cat = coded_custom_attr_type(md);
    let rs = coded_resolution_scope(md);
    let tomd = coded_type_or_method_def(md);
    let field_idx = if rows(md, 4) > 0xFFFF { 4 } else { 2 };
    let method_idx = if rows(md, 6) > 0xFFFF { 4 } else { 2 };
    let param_idx = if rows(md, 8) > 0xFFFF { 4 } else { 2 };
    let event_idx = if rows(md, 20) > 0xFFFF { 4 } else { 2 };
    let property_idx = if rows(md, 23) > 0xFFFF { 4 } else { 2 };
    let assemblyref_idx = if rows(md, 35) > 0xFFFF { 4 } else { 2 };
    let module_ref_idx = if rows(md, 26) > 0xFFFF { 4 } else { 2 };
    let generic_param_idx = if rows(md, 42) > 0xFFFF { 4 } else { 2 };

    let sz = match table_id {
        0x00 => 2 + s + g * 3, // Module: Generation(u2), Name, Mvid, EncId, EncBaseId
        0x01 => rs + s + s,    // TypeRef: ResolutionScope, TypeName, TypeNamespace
        0x02 => 4 + s + s + tdor + field_idx + method_idx, // TypeDef
        0x03 => field_idx,     // FieldPtr
        0x04 => 2 + s + b,     // Field
        0x05 => method_idx,    // MethodPtr
        0x06 => 4 + 2 + 2 + s + b + param_idx, // MethodDef: RVA(u4), ImplFlags(u2), Flags(u2), Name, Signature, ParamList
        0x07 => param_idx,                     // ParamPtr
        0x08 => 2 + 2 + s,                     // Param: Flags, Sequence, Name
        0x09 => tdor + tdor,                   // InterfaceImpl: Class, Interface
        0x0A => mrp + s + b,                   // MemberRef: Class, Name, Signature
        0x0B => 2 + has_const + b,             // Constant
        0x0C => has_ca + s + b,                // CustomAttribute
        0x0D => has_fm + has_fm,               // FieldMarshal
        0x0E => 2 + has_ds + b,                // DeclSecurity
        0x0F => 2 + 4 + s,                     // ClassLayout
        0x10 => field_idx,                     // FieldLayout
        0x11 => b,                             // StandAloneSig
        0x12 => tdor + tdor,                   // EventMap
        0x13 => event_idx,                     // EventPtr
        0x14 => 2 + s + tdor,                  // Event
        0x15 => tdor + has_sem + mdor,         // PropertyMap
        0x16 => property_idx,                  // PropertyPtr
        0x17 => 2 + s + b,                     // Property
        0x18 => 2 + has_sem + b,               // MethodSemantics
        0x19 => tdor + mdor + mdor,            // MethodImpl
        0x1A => s,                             // ModuleRef
        0x1B => b,                             // TypeSpec
        0x1C => 2 + mfwd + s + module_ref_idx, // ImplMap: MappingFlags, MemberForwarded, ImportName, ImportScope (ModuleRef)
        0x1D => 4 + field_idx,                 // FieldRVA
        0x1E => 2 + 2 + 2 + 2 + 2 + 2,         // ENCLog (unused) / edit-and-continue
        0x1F => 4,                             // ENCMap
        0x20 => 4 + 4 + 4 + 2 + 2 + 4 + b + s + s, // Assembly
        0x21 => 4,                             // AssemblyProcessor
        0x22 => 4 + 4 + 4,                     // AssemblyOS
        0x23 => 2 + 2 + 2 + 2 + 4 + b + s + s + b, // AssemblyRef
        0x24 => 4 + assemblyref_idx,           // AssemblyRefProcessor
        0x25 => 4 + 4 + 4 + assemblyref_idx,   // AssemblyRefOS
        0x26 => s,                             // File
        0x27 => 4 + 4 + s + s + impl_,         // ExportedType
        0x28 => s + s + b,                     // ManifestResource
        0x29 => tdor + s,                      // NestedClass
        0x2A => 2 + 2 + tomd + s + b,          // GenericParam
        0x2B => mdor + b,                      // MethodSpec
        0x2C => generic_param_idx + tdor,      // GenericParamConstraint
        _ => return None,
    };
    Some(sz)
}

fn parse_metadata(
    bytes: &[u8],
    secs: &[Sec],
    metadata_rva: u64,
    metadata_size: usize,
) -> Result<Metadata, String> {
    let off = rva_to_off(secs, metadata_rva).ok_or("metadata RVA out of range")?;
    let md = bytes
        .get(off..off.saturating_add(metadata_size).min(bytes.len()))
        .ok_or("metadata out of range")?;
    if md.len() < 16 {
        return Err("metadata too small".into());
    }
    let sig = rd32(md, 0).ok_or("md sig")?;
    if sig != 0x424A5342 {
        return Err("bad metadata signature".into());
    }
    let ver_len = rd32(md, 12).ok_or("md ver len")? as usize;
    let mut p = 16 + ver_len;
    // align to 4
    if !p.is_multiple_of(4) {
        p += 4 - (p % 4);
    }
    if p + 4 > md.len() {
        return Err("metadata streams truncated".into());
    }
    let _flags = rd16(md, p).unwrap_or(0);
    let nstreams = rd16(md, p + 2).unwrap_or(0) as usize;
    p += 4;
    let mut streams: Vec<(String, Stream)> = Vec::new();
    for _ in 0..nstreams {
        if p + 8 > md.len() {
            break;
        }
        let soff = rd32(md, p).unwrap_or(0) as usize;
        let ssize = rd32(md, p + 4).unwrap_or(0) as usize;
        p += 8;
        let name_start = p;
        while p < md.len() && md[p] != 0 {
            p += 1;
        }
        let name = String::from_utf8_lossy(&md[name_start..p.min(md.len())]).to_string();
        p += 1; // null
        // align to 4
        if !p.is_multiple_of(4) {
            p += 4 - (p % 4);
        }
        streams.push((
            name,
            Stream {
                off: soff,
                size: ssize,
            },
        ));
    }

    let mut meta = Metadata::default();
    for (name, st) in &streams {
        let data = md
            .get(st.off..st.off.saturating_add(st.size).min(md.len()))
            .unwrap_or(&[])
            .to_vec();
        match name.as_str() {
            "#Strings" => meta.strings = data,
            "#US" => meta.us = data,
            "#Blob" => meta.blob = data,
            "#GUID" => { /* not needed */ }
            "#~" | "#-" => meta.tables = data,
            _ => {}
        }
    }
    if meta.tables.is_empty() {
        return Err("no #~ metadata stream".into());
    }
    parse_tables_stream(&mut meta)?;
    Ok(meta)
}

fn parse_tables_stream(meta: &mut Metadata) -> Result<(), String> {
    let t = &meta.tables;
    if t.len() < 24 {
        return Err("#~ stream too small".into());
    }
    // reserved u32, major u8, minor u8, heapsizes u8, reserved u8, valid u64, sorted u64
    let heap_sizes = t[6];
    meta.strings_heap_wide = heap_sizes & 0x01 != 0;
    meta.guid_heap_wide = heap_sizes & 0x02 != 0;
    meta.blob_heap_wide = heap_sizes & 0x04 != 0;
    let valid = u64::from_le_bytes(t[8..16].try_into().unwrap_or([0; 8]));
    let _sorted = u64::from_le_bytes(t[16..24].try_into().unwrap_or([0; 8]));
    let mut p = 24usize;
    for i in 0..64usize {
        if (valid & (1u64 << i)) != 0 {
            if p + 4 > t.len() {
                return Err("#~ rows truncated".into());
            }
            meta.table_rows[i] = rd32(t, p).unwrap_or(0);
            meta.table_present[i] = true;
            p += 4;
        }
    }
    // p is now start of table data; store tables with a synthetic header offset by rebuilding.
    // Easier to store the data slice starting at p and remember p as base.
    // We'll keep meta.tables as the original and use an offset.
    // But easier: trim.
    meta.tables = t[p..].to_vec();
    Ok(())
}

fn read_idx(bytes: &[u8], off: &mut usize, wide: bool) -> Option<u32> {
    if wide {
        let v = rd32(bytes, *off)?;
        *off += 4;
        Some(v)
    } else {
        let v = rd16(bytes, *off)? as u32;
        *off += 2;
        Some(v)
    }
}
fn read_u16(bytes: &[u8], off: &mut usize) -> Option<u16> {
    let v = rd16(bytes, *off)?;
    *off += 2;
    Some(v)
}
fn read_u32(bytes: &[u8], off: &mut usize) -> Option<u32> {
    let v = rd32(bytes, *off)?;
    *off += 4;
    Some(v)
}

fn table_offset(meta: &Metadata, table_id: usize) -> Option<usize> {
    if table_id >= 64 || !meta.table_present[table_id] {
        return None;
    }
    let mut off = 0usize;
    for id in 0..table_id {
        if !meta.table_present[id] {
            continue;
        }
        let sz = table_row_size(id, meta)?;
        off = off.checked_add(sz.checked_mul(meta.table_rows[id] as usize)?)?;
    }
    Some(off)
}

#[derive(Clone, Debug)]
struct TypeRefRow {
    _scope: u32,
    name: String,
    namespace: String,
}
#[derive(Clone, Debug)]
struct TypeDefRow {
    _flags: u32,
    name: String,
    namespace: String,
    _extends: u32,
    _field_list: u32,
    method_list: u32,
}
#[derive(Clone, Debug)]
struct MethodDefRow {
    rva: u32,
    _impl_flags: u16,
    _flags: u16,
    name: String,
    _sig: u32,
    _param_list: u32,
}
#[derive(Clone, Debug)]
struct MemberRefRow {
    class: u32,
    name: String,
    _sig_blob: Vec<u8>,
}

fn read_typeref(meta: &Metadata, row: u32) -> Option<TypeRefRow> {
    if row == 0 || row > rows(meta, 1) {
        return None;
    }
    let base = table_offset(meta, 1)?;
    let sz = table_row_size(1, meta)?;
    let mut off = base + sz * (row as usize - 1);
    let t = &meta.tables;
    let scope = read_idx(t, &mut off, coded_resolution_scope(meta) == 4)?;
    let name_idx = read_idx(t, &mut off, meta.strings_heap_wide)?;
    let ns_idx = read_idx(t, &mut off, meta.strings_heap_wide)?;
    Some(TypeRefRow {
        _scope: scope,
        name: meta.str(name_idx),
        namespace: meta.str(ns_idx),
    })
}

fn read_typedef(meta: &Metadata, row: u32) -> Option<TypeDefRow> {
    if row == 0 || row > rows(meta, 2) {
        return None;
    }
    let base = table_offset(meta, 2)?;
    let sz = table_row_size(2, meta)?;
    let mut off = base + sz * (row as usize - 1);
    let t = &meta.tables;
    let flags = read_u32(t, &mut off)?;
    let name_idx = read_idx(t, &mut off, meta.strings_heap_wide)?;
    let ns_idx = read_idx(t, &mut off, meta.strings_heap_wide)?;
    let extends = read_idx(t, &mut off, coded_type_def_or_ref(meta) == 4)?;
    let field_list = read_idx(t, &mut off, rows(meta, 4) > 0xFFFF)?;
    let method_list = read_idx(t, &mut off, rows(meta, 6) > 0xFFFF)?;
    Some(TypeDefRow {
        _flags: flags,
        name: meta.str(name_idx),
        namespace: meta.str(ns_idx),
        _extends: extends,
        _field_list: field_list,
        method_list,
    })
}

fn read_methoddef(meta: &Metadata, row: u32) -> Option<MethodDefRow> {
    if row == 0 || row > rows(meta, 6) {
        return None;
    }
    let base = table_offset(meta, 6)?;
    let sz = table_row_size(6, meta)?;
    let mut off = base + sz * (row as usize - 1);
    let t = &meta.tables;
    let rva = read_u32(t, &mut off)?;
    let impl_flags = read_u16(t, &mut off)?;
    let flags = read_u16(t, &mut off)?;
    let name_idx = read_idx(t, &mut off, meta.strings_heap_wide)?;
    let sig = read_idx(t, &mut off, meta.blob_heap_wide)?;
    let param_list = read_idx(t, &mut off, rows(meta, 8) > 0xFFFF)?;
    Some(MethodDefRow {
        rva,
        _impl_flags: impl_flags,
        _flags: flags,
        name: meta.str(name_idx),
        _sig: sig,
        _param_list: param_list,
    })
}

fn read_memberref(meta: &Metadata, row: u32) -> Option<MemberRefRow> {
    if row == 0 || row > rows(meta, 10) {
        return None;
    }
    let base = table_offset(meta, 10)?;
    let sz = table_row_size(10, meta)?;
    let mut off = base + sz * (row as usize - 1);
    let t = &meta.tables;
    let class = read_idx(t, &mut off, coded_member_ref_parent(meta) == 4)?;
    let name_idx = read_idx(t, &mut off, meta.strings_heap_wide)?;
    let sig_idx = read_idx(t, &mut off, meta.blob_heap_wide)?;
    let sig_blob = meta.blob(sig_idx).unwrap_or(&[]).to_vec();
    Some(MemberRefRow {
        class,
        name: meta.str(name_idx),
        _sig_blob: sig_blob,
    })
}

fn read_moduleref(meta: &Metadata, row: u32) -> Option<String> {
    if row == 0 || row > rows(meta, 26) {
        return None;
    }
    let base = table_offset(meta, 26)?;
    let sz = table_row_size(26, meta)?;
    let mut off = base + sz * (row as usize - 1);
    let name_idx = read_idx(&meta.tables, &mut off, meta.strings_heap_wide)?;
    Some(meta.str(name_idx))
}

/// Every ImplMap row resolved against the metadata (ECMA-335
/// II.22.22). Rows whose bytes fall outside the tables stream are
/// skipped; a forwarded MethodDef or ModuleRef row that does not
/// resolve leaves the corresponding name empty rather than dropping
/// the import.
fn resolve_pinvokes(meta: &Metadata) -> Vec<PinvokeImport> {
    let count = rows(meta, 0x1C);
    let mut out = Vec::new();
    if count == 0 {
        return out;
    }
    let Some(base) = table_offset(meta, 0x1C) else {
        return out;
    };
    let Some(sz) = table_row_size(0x1C, meta) else {
        return out;
    };
    let member_forwarded_wide = coded_member_forwarded(meta) == 4;
    let import_scope_wide = rows(meta, 26) > 0xFFFF;
    for i in 1..=count {
        let Some(off) = sz
            .checked_mul(i as usize - 1)
            .and_then(|d| base.checked_add(d))
        else {
            break;
        };
        let Some(slice) = off
            .checked_add(sz)
            .and_then(|end| meta.tables.get(off..end))
        else {
            break;
        };
        let Some(row) = parse_implmap_row(
            slice,
            member_forwarded_wide,
            meta.strings_heap_wide,
            import_scope_wide,
        ) else {
            continue;
        };
        let member_is_method = row.member_is_method();
        let method_name = if member_is_method {
            match read_methoddef(meta, row.member_row()) {
                Some(m) => {
                    let owner = method_owner_name(meta, row.member_row())
                        .unwrap_or_else(|| "<Module>".to_string());
                    format!("{}.{}", owner, m.name)
                }
                None => String::new(),
            }
        } else {
            String::new()
        };
        out.push(PinvokeImport {
            mapping_flags: row.mapping_flags,
            member_row: row.member_row(),
            member_is_method,
            method_name,
            import_name: meta.str(row.import_name),
            module_name: read_moduleref(meta, row.import_scope).unwrap_or_default(),
            module_ref_row: row.import_scope,
        });
    }
    out
}

/// Every AssemblyRef row resolved against the metadata (ECMA-335
/// II.22.21). Stops at the first malformed row — bytes outside the
/// `#~` stream, a row too short for its columns, or a table row size
/// that disagrees with the heap widths — keeping the references
/// already resolved and returning a message that says where it
/// stopped; the caller surfaces that message after the summary.
fn resolve_assemblyrefs(meta: &Metadata) -> (Vec<AssemblyReference>, Option<String>) {
    let count = rows(meta, 0x23);
    let mut out = Vec::new();
    if count == 0 {
        return (out, None);
    }
    let Some(base) = table_offset(meta, 0x23) else {
        return (
            out,
            Some("[dotnet] references: AssemblyRef table offset unavailable; stopped".into()),
        );
    };
    let Some(sz) = table_row_size(0x23, meta) else {
        return (
            out,
            Some("[dotnet] references: AssemblyRef row size unavailable; stopped".into()),
        );
    };
    // The four version words and the flags (12 bytes), then the blob,
    // string, string and blob heap indexes in column order.
    let expected = 12
        + heap_idx(meta.blob_heap_wide)
        + heap_idx(meta.strings_heap_wide)
        + heap_idx(meta.strings_heap_wide)
        + heap_idx(meta.blob_heap_wide);
    if sz != expected {
        return (
            out,
            Some(format!(
                "[dotnet] references: AssemblyRef row size {sz} != expected {expected} \
                 for the heap widths; stopped"
            )),
        );
    }
    for i in 1..=count {
        let malformed = |resolved: usize| {
            format!(
                "[dotnet] references: malformed AssemblyRef row {i}; \
                 stopped after {resolved} references"
            )
        };
        let Some(off) = sz
            .checked_mul(i as usize - 1)
            .and_then(|d| base.checked_add(d))
        else {
            let n = out.len();
            return (out, Some(malformed(n)));
        };
        let Some(slice) = off
            .checked_add(sz)
            .and_then(|end| meta.tables.get(off..end))
        else {
            let n = out.len();
            return (out, Some(malformed(n)));
        };
        let Some(row) = parse_assemblyref_row(slice, meta.strings_heap_wide, meta.blob_heap_wide)
        else {
            let n = out.len();
            return (out, Some(malformed(n)));
        };
        out.push(AssemblyReference {
            row: i,
            major_version: row.major_version,
            minor_version: row.minor_version,
            build_number: row.build_number,
            revision_number: row.revision_number,
            flags: row.flags,
            name: meta.str(row.name),
            culture: meta.str(row.culture),
            public_key_or_token: meta.blob(row.public_key_or_token).unwrap_or(&[]).to_vec(),
            hash_value: meta.blob(row.hash_value).unwrap_or(&[]).to_vec(),
        });
    }
    (out, None)
}

fn full_type_name(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_string()
    } else {
        format!("{namespace}.{name}")
    }
}

fn method_owner_name(meta: &Metadata, method_row: u32) -> Option<String> {
    let type_count = rows(meta, 2);
    if type_count == 0 {
        return None;
    }
    let mut best: Option<(u32, TypeDefRow)> = None;
    for i in 1..=type_count {
        let Some(td) = read_typedef(meta, i) else {
            continue;
        };
        let start = td.method_list;
        if start == 0 {
            continue;
        }
        if start <= method_row {
            let dominated = match &best {
                Some((_, b)) => start >= b.method_list,
                None => true,
            };
            if dominated {
                best = Some((i, td));
            }
        }
    }
    let (idx, td) = best?;
    // verify method_row is within range
    let next_start = if idx < type_count {
        read_typedef(meta, idx + 1)
            .map(|n| n.method_list)
            .unwrap_or(rows(meta, 6) + 1)
    } else {
        rows(meta, 6) + 1
    };
    if method_row < td.method_list || method_row >= next_start {
        return None;
    }
    Some(full_type_name(&td.namespace, &td.name))
}

fn resolve_token(meta: &Metadata, token: u32) -> String {
    let table = (token >> 24) as u8;
    let row = token & 0x00FF_FFFF;
    match table {
        0x02 => {
            // TypeDef
            if let Some(td) = read_typedef(meta, row) {
                return full_type_name(&td.namespace, &td.name);
            }
        }
        0x01 => {
            // TypeRef
            if let Some(tr) = read_typeref(meta, row) {
                return full_type_name(&tr.namespace, &tr.name);
            }
        }
        0x06 => {
            // MethodDef
            if let Some(mdrow) = read_methoddef(meta, row) {
                let owner = method_owner_name(meta, row).unwrap_or_else(|| "<global>".to_string());
                return format!("{owner}::{name}", name = mdrow.name);
            }
        }
        0x0A => {
            // MemberRef
            if let Some(mr) = read_memberref(meta, row) {
                let owner = resolve_memberref_parent(meta, mr.class);
                return format!("{owner}::{name}", name = mr.name);
            }
        }
        0x70 => {
            // UserString: render as a quoted literal, not the token.
            if let Some(s) = user_string(&meta.us, token) {
                return quote_user_string(&s);
            }
        }
        0x2B => {
            // MethodSpec: generic method instantiation.
            if let Some(name) = resolve_methodspec(meta, row) {
                return name;
            }
        }
        0x1B => {
            // TypeSpec: rendered from its type signature when possible.
            if let Some(name) = resolve_typespec(meta, row, 0) {
                return name;
            }
            return format!("typespec_{row}");
        }
        _ => {}
    }
    format!("token_0x{token:08X}")
}

fn resolve_memberref_parent(meta: &Metadata, coded: u32) -> String {
    let tag = coded & 0x7; // 3 bits
    let row = coded >> 3;
    match tag {
        0 => {
            // TypeDef
            if let Some(td) = read_typedef(meta, row) {
                return full_type_name(&td.namespace, &td.name);
            }
        }
        1 => {
            // TypeRef
            if let Some(tr) = read_typeref(meta, row) {
                return full_type_name(&tr.namespace, &tr.name);
            }
        }
        2 => {
            // ModuleRef
            return format!("moduleref_{row}");
        }
        3 => {
            // MethodDef
            if let Some(m) = read_methoddef(meta, row) {
                let owner = method_owner_name(meta, row).unwrap_or_else(|| "<global>".to_string());
                return format!("{owner}::{name}", name = m.name);
            }
        }
        4 => {
            // TypeSpec: a generic instantiation names its owner better
            // than the placeholder when its signature parses.
            if let Some(name) = resolve_typespec(meta, row, 0) {
                return name;
            }
            return format!("typespec_{row}");
        }
        _ => {}
    }
    format!("parent_0x{coded:08X}")
}

/// `Database::debug_sections` name under which the loader stores the
/// rendered generic instantiations of MethodSpec (`0x2B`) and TypeSpec
/// (`0x1B`) tokens, so the CIL frontend (`decompile_cil`, which receives
/// only the `Database`) can render raw generic tokens the same way it
/// resolves `ldstr` tokens against the `#US` heap section. Encoding: a
/// sequence of records — token (`u32` LE), name length (`u16` LE,
/// `0xFFFF` when absent), then that many UTF-8 bytes.
pub const GENERIC_TOKENS_SECTION: &str = "#GEN";

/// Append one rendered generic token name to a `#GEN` section image
/// (see [`GENERIC_TOKENS_SECTION`]). Names too long for the `u16`
/// length field are skipped rather than truncated.
pub fn encode_generic_record(section: &mut Vec<u8>, token: u32, name: &str) {
    if name.len() > 0xFFFE {
        return;
    }
    section.extend_from_slice(&token.to_le_bytes());
    section.extend_from_slice(&(name.len() as u16).to_le_bytes());
    section.extend_from_slice(name.as_bytes());
}

/// The rendered name stored for `token` in a `#GEN` section image (see
/// [`GENERIC_TOKENS_SECTION`]); `None` when the token is absent or the
/// image is truncated before its record.
pub fn generic_name_for_token(section: &[u8], token: u32) -> Option<String> {
    let mut p = 0usize;
    while p + 6 <= section.len() {
        let stored = rd32(section, p)?;
        let name_len = rd16(section, p + 4)?;
        p += 6;
        if name_len == 0xFFFF {
            continue;
        }
        let bytes = section.get(p..p + name_len as usize)?;
        p += name_len as usize;
        if stored == token {
            return Some(String::from_utf8_lossy(bytes).into_owned());
        }
    }
    None
}

#[derive(Clone, Debug)]
struct MethodSpecRow {
    method: u32,
    instantiation: u32,
}

fn read_methodspec(meta: &Metadata, row: u32) -> Option<MethodSpecRow> {
    if row == 0 || row > rows(meta, 0x2B) {
        return None;
    }
    let base = table_offset(meta, 0x2B)?;
    let sz = table_row_size(0x2B, meta)?;
    let mut off = base + sz * (row as usize - 1);
    let t = &meta.tables;
    let method = read_idx(t, &mut off, coded_method_def_or_ref(meta) == 4)?;
    let instantiation = read_idx(t, &mut off, meta.blob_heap_wide)?;
    Some(MethodSpecRow {
        method,
        instantiation,
    })
}

fn read_typespec(meta: &Metadata, row: u32) -> Option<u32> {
    if row == 0 || row > rows(meta, 0x1B) {
        return None;
    }
    let base = table_offset(meta, 0x1B)?;
    let sz = table_row_size(0x1B, meta)?;
    let mut off = base + sz * (row as usize - 1);
    read_idx(&meta.tables, &mut off, meta.blob_heap_wide)
}

/// A compressed unsigned integer in a signature blob (ECMA-335
/// II.23.2): the same leading-bit length scheme as a blob-heap length.
fn sig_unsigned(sig: &[u8], pos: &mut usize) -> Option<u32> {
    let (value, nbytes) = decode_blob_len(sig, *pos)?;
    *pos += nbytes;
    u32::try_from(value).ok()
}

/// Drop `` `N `` arity suffixes from a generic type name (`List\`1`
/// becomes `List` ahead of a rendered `<...>` argument list).
fn strip_type_arity(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '`' && chars.peek().is_some_and(|p| p.is_ascii_digit()) {
            while matches!(chars.peek(), Some(p) if p.is_ascii_digit()) {
                chars.next();
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Render one element type from a signature blob at `*pos` (ECMA-335
/// II.23.2.12), advancing `pos` past it. `resolve_coded` maps a
/// TypeDefOrRefOrSpec coded index (tag in the low 2 bits: 0 TypeDef,
/// 1 TypeRef, 2 TypeSpec) to a type name. Returns `None` on truncated
/// or unsupported encodings (e.g. `FNPTR`, whose method signature this
/// renderer does not expand), so callers keep their plain fallback.
fn parse_type_at(
    sig: &[u8],
    pos: &mut usize,
    resolve_coded: &dyn Fn(u32) -> Option<String>,
    depth: usize,
) -> Option<String> {
    if depth > 64 {
        return None;
    }
    // Custom modifiers precede the type they qualify; skip each with
    // its coded token. PINNED (0x45) carries no operand.
    loop {
        match *sig.get(*pos)? {
            0x1F | 0x20 => {
                *pos += 1;
                sig_unsigned(sig, pos)?;
            }
            0x45 => *pos += 1,
            _ => break,
        }
    }
    let elem = *sig.get(*pos)?;
    *pos += 1;
    let name = match elem {
        0x01 => "System.Void",
        0x02 => "System.Boolean",
        0x03 => "System.Char",
        0x04 => "System.SByte",
        0x05 => "System.Byte",
        0x06 => "System.Int16",
        0x07 => "System.UInt16",
        0x08 => "System.Int32",
        0x09 => "System.UInt32",
        0x0A => "System.Int64",
        0x0B => "System.UInt64",
        0x0C => "System.Single",
        0x0D => "System.Double",
        0x0E => "System.String",
        0x18 => "System.IntPtr",
        0x19 => "System.UIntPtr",
        0x1C => "System.Object",
        0x16 => "System.TypedReference",
        0x11 | 0x12 => {
            // VALUETYPE / CLASS, followed by a coded type index.
            let coded = sig_unsigned(sig, pos)?;
            return resolve_coded(coded);
        }
        0x13 => return Some(format!("!{}", sig_unsigned(sig, pos)?)),
        0x1E => return Some(format!("!!{}", sig_unsigned(sig, pos)?)),
        0x0F => {
            let inner = parse_type_at(sig, pos, resolve_coded, depth + 1)?;
            return Some(format!("{inner}*"));
        }
        0x10 => {
            let inner = parse_type_at(sig, pos, resolve_coded, depth + 1)?;
            return Some(format!("{inner}&"));
        }
        0x1D => {
            let inner = parse_type_at(sig, pos, resolve_coded, depth + 1)?;
            return Some(format!("{inner}[]"));
        }
        0x14 => {
            // ARRAY: element type, then ArrayShape (rank, bounds,
            // lower bounds); only the rank survives rendering.
            let inner = parse_type_at(sig, pos, resolve_coded, depth + 1)?;
            let rank = sig_unsigned(sig, pos)?;
            if rank > 256 {
                return None;
            }
            let num_bounds = sig_unsigned(sig, pos)?;
            for _ in 0..num_bounds {
                sig_unsigned(sig, pos)?;
                sig_unsigned(sig, pos)?;
            }
            let num_lo = sig_unsigned(sig, pos)?;
            for _ in 0..num_lo {
                sig_unsigned(sig, pos)?;
            }
            let commas = if rank == 0 {
                String::new()
            } else {
                ",".repeat(rank as usize - 1)
            };
            return Some(format!("{inner}[{commas}]"));
        }
        0x15 => {
            // GENERICINST (CLASS|VALUETYPE) coded GenArgCount Type*
            let kind = *sig.get(*pos)?;
            if kind != 0x11 && kind != 0x12 {
                return None;
            }
            *pos += 1;
            let coded = sig_unsigned(sig, pos)?;
            let base = strip_type_arity(&resolve_coded(coded)?);
            let count = sig_unsigned(sig, pos)?;
            if count == 0 {
                return None;
            }
            let mut args = Vec::new();
            for _ in 0..count {
                args.push(parse_type_at(sig, pos, resolve_coded, depth + 1)?);
            }
            return Some(format!("{base}<{}>", args.join(", ")));
        }
        _ => return None,
    };
    Some(name.to_string())
}

/// Render the single type encoded in a type-signature blob (a TypeSpec
/// blob, ECMA-335 II.23.2.14). `resolve_coded` maps a TypeDefOrRefOrSpec
/// coded index to a type name; see [`parse_type_at`].
pub fn parse_type_signature(
    sig: &[u8],
    resolve_coded: &dyn Fn(u32) -> Option<String>,
) -> Option<String> {
    let mut pos = 0usize;
    parse_type_at(sig, &mut pos, resolve_coded, 0)
}

/// Render the generic arguments of a MethodSpec instantiation blob
/// (ECMA-335 II.23.2.15): a header byte, a compressed argument count,
/// then that many types. The standard header is `0x0A`
/// (`IMAGE_CEE_CS_CALLCONV_GENERICINST`); the element-type
/// `GENERICINST` marker `0x15` and the generic calling-convention byte
/// `0x10` are also accepted, as producers that follow the element-type
/// table emit the former. `resolve_coded` maps a TypeDefOrRefOrSpec
/// coded index to a type name; see [`parse_type_at`].
pub fn parse_methodspec_signature(
    sig: &[u8],
    resolve_coded: &dyn Fn(u32) -> Option<String>,
) -> Option<Vec<String>> {
    let header = *sig.first()?;
    if !matches!(header, 0x0A | 0x15 | 0x10) {
        return None;
    }
    let mut pos = 1usize;
    let count = sig_unsigned(sig, &mut pos)?;
    if count == 0 {
        return None;
    }
    let mut args = Vec::new();
    for _ in 0..count {
        args.push(parse_type_at(sig, &mut pos, resolve_coded, 0)?);
    }
    Some(args)
}

/// `Database::debug_sections` name under which the loader stores the
/// resolved local types of every method whose fat header carries a
/// `localVarSigTok`, so the CIL frontend (`decompile_cil`, which
/// receives only the `Database` and its `Function`) can type the
/// local declarations it prints. This is the same channel as the
/// `#EH` clauses above, and records are keyed the same way — by
/// function address, not by MethodDef token, because `Function`
/// carries the address and no token. Encoding: a sequence of
/// per-method records — function address (`u64` LE), local count
/// (`u32` LE), then per local a name length (`u16` LE, `0xFFFF` for
/// an unresolved entry) and that many UTF-8 bytes.
pub const LOCAL_TYPES_SECTION: &str = "#LOCALS";

/// Parse a local-variable signature blob (ECMA-335 II.23.2.13): the
/// `IMAGE_CEE_CS_CALLCONV_LOCAL_SIG` header byte (`0x07`), a
/// compressed local count, then that many element types (custom
/// modifiers and `PINNED` are skipped by [`parse_type_at`]).
/// `resolve_coded` maps a TypeDefOrRefOrSpec coded index to a type
/// name; see [`parse_type_at`]. The parse is all-or-nothing, like
/// [`parse_methodspec_signature`]: a missing or wrong header, a
/// truncated blob, or any element type the renderer cannot resolve
/// yields an empty vector (a well-formed count of zero does too),
/// so callers store nothing and keep the untyped rendering.
pub fn parse_local_sig(sig: &[u8], resolve_coded: &dyn Fn(u32) -> Option<String>) -> Vec<String> {
    if sig.first() != Some(&0x07) {
        return Vec::new();
    }
    let mut pos = 1usize;
    let Some(count) = sig_unsigned(sig, &mut pos) else {
        return Vec::new();
    };
    let mut types = Vec::new();
    for _ in 0..count {
        let Some(ty) = parse_type_at(sig, &mut pos, resolve_coded, 0) else {
            return Vec::new();
        };
        types.push(ty);
    }
    types
}

/// Append the resolved local types of one method to a `#LOCALS`
/// section image (see [`LOCAL_TYPES_SECTION`]). An empty type list,
/// or any name too long for the `u16` length field, stores nothing.
pub fn encode_local_record(section: &mut Vec<u8>, func_addr: u64, types: &[String]) {
    if types.is_empty() || types.iter().any(|t| t.len() > 0xFFFE) {
        return;
    }
    section.extend_from_slice(&func_addr.to_le_bytes());
    section.extend_from_slice(&(types.len() as u32).to_le_bytes());
    for ty in types {
        section.extend_from_slice(&(ty.len() as u16).to_le_bytes());
        section.extend_from_slice(ty.as_bytes());
    }
}

/// Decode the local types stored for `func_addr` in a `#LOCALS`
/// section image (see [`LOCAL_TYPES_SECTION`]); empty when the
/// method stored none or the image is truncated before its record.
pub fn local_types_for_section(section: &[u8], func_addr: u64) -> Vec<String> {
    let mut p = 0usize;
    while p + 12 <= section.len() {
        let (Some(addr), Some(count)) = (rd64(section, p), rd32(section, p + 8)) else {
            break;
        };
        p += 12;
        let mut types = Vec::new();
        let mut complete = true;
        for _ in 0..count {
            let Some(name_len) = rd16(section, p) else {
                complete = false;
                break;
            };
            p += 2;
            if name_len == 0xFFFF {
                types.push(String::new());
                continue;
            }
            let Some(bytes) = section.get(p..p + name_len as usize) else {
                complete = false;
                break;
            };
            p += name_len as usize;
            types.push(String::from_utf8_lossy(bytes).into_owned());
        }
        if !complete {
            break;
        }
        if addr == func_addr {
            return types;
        }
    }
    Vec::new()
}

/// The `LocalVarSigTok` of the method body at the start of
/// `method_body` (ECMA-335 II.25.4.3): the token at offset 8 of a fat
/// header. Tiny headers carry no locals signature, and truncated or
/// invalid headers yield 0.
pub fn local_var_sig_token(method_body: &[u8]) -> u32 {
    let Some(b0) = method_body.first().copied() else {
        return 0;
    };
    if b0 & 0x3 != 3 {
        return 0; // tiny (or invalid) header: no localVarSigTok field
    }
    rd32(method_body, 8).unwrap_or(0)
}

fn read_standalone_sig(meta: &Metadata, row: u32) -> Option<u32> {
    if row == 0 || row > rows(meta, 0x11) {
        return None;
    }
    let base = table_offset(meta, 0x11)?;
    let sz = table_row_size(0x11, meta)?;
    let mut off = base + sz * (row as usize - 1);
    read_idx(&meta.tables, &mut off, meta.blob_heap_wide)
}

/// Resolve a `StandAloneSig` token (`0x11xxxxxx`) to its local type
/// names via the `#Blob` heap; `None` for other tables, row 0, an
/// out-of-range row, or a signature [`parse_local_sig`] rejects.
fn resolve_local_sig(meta: &Metadata, token: u32) -> Option<Vec<String>> {
    if token >> 24 != 0x11 {
        return None;
    }
    let row = token & 0x00FF_FFFF;
    if row == 0 {
        return None;
    }
    let blob = meta.blob(read_standalone_sig(meta, row)?)?;
    let types = parse_local_sig(blob, &|coded| coded_type_name(meta, coded, 0));
    if types.is_empty() { None } else { Some(types) }
}

fn coded_type_name(meta: &Metadata, coded: u32, depth: usize) -> Option<String> {
    let row = coded >> 2;
    if row == 0 {
        return None;
    }
    match coded & 0x3 {
        0 => read_typedef(meta, row).map(|td| full_type_name(&td.namespace, &td.name)),
        1 => read_typeref(meta, row).map(|tr| full_type_name(&tr.namespace, &tr.name)),
        2 => resolve_typespec(meta, row, depth),
        _ => None,
    }
}

fn resolve_typespec(meta: &Metadata, row: u32, depth: usize) -> Option<String> {
    if depth > 32 {
        return None;
    }
    let blob = meta.blob(read_typespec(meta, row)?)?;
    parse_type_signature(blob, &|coded| coded_type_name(meta, coded, depth + 1))
}

fn resolve_method_def_or_ref(meta: &Metadata, coded: u32) -> Option<String> {
    let row = coded >> 1;
    match coded & 0x1 {
        0 => {
            let m = read_methoddef(meta, row)?;
            let owner = method_owner_name(meta, row).unwrap_or_else(|| "<global>".to_string());
            Some(format!("{owner}::{}", m.name))
        }
        1 => {
            let m = read_memberref(meta, row)?;
            Some(format!(
                "{}::{}",
                resolve_memberref_parent(meta, m.class),
                m.name
            ))
        }
        _ => None,
    }
}

fn resolve_methodspec(meta: &Metadata, row: u32) -> Option<String> {
    let spec = read_methodspec(meta, row)?;
    let base = resolve_method_def_or_ref(meta, spec.method)?;
    let blob = meta.blob(spec.instantiation)?;
    let args = parse_methodspec_signature(blob, &|coded| coded_type_name(meta, coded, 0))?;
    Some(format!("{base}<{}>", args.join(", ")))
}

#[derive(Clone, Debug)]
struct MethodBody {
    code: Vec<u8>,
    _max_stack: u16,
    local_var_sig_tok: u32,
    eh_clauses: Vec<EhClause>,
}

fn parse_method_body(bytes: &[u8], secs: &[Sec], rva: u32) -> Option<MethodBody> {
    if rva == 0 {
        return None;
    }
    let off = rva_to_off(secs, rva as u64)?;
    let b0 = *bytes.get(off)?;
    let kind = b0 & 0x3;
    if kind == 2 {
        // Tiny: size is upper 6 bits
        let code_size = (b0 >> 2) as usize;
        let code = bytes.get(off + 1..off + 1 + code_size)?.to_vec();
        Some(MethodBody {
            code,
            _max_stack: 8,
            local_var_sig_tok: 0,
            eh_clauses: Vec::new(),
        })
    } else if kind == 3 {
        // Fat
        let b1 = *bytes.get(off + 1)?;
        let flags_and_size = u16::from_le_bytes([b0, b1]);
        let header_dwords = ((flags_and_size >> 12) & 0xF) as usize;
        let _has_more_sections = (flags_and_size & 0x8) != 0;
        let _init_locals = (flags_and_size & 0x10) != 0;
        let header_size = header_dwords * 4;
        if header_size < 12 {
            return None;
        }
        if off + header_size > bytes.len() {
            return None;
        }
        let max_stack = rd16(bytes, off + 2)?;
        let code_size = rd32(bytes, off + 4)? as usize;
        let local_var_sig_tok = local_var_sig_token(bytes.get(off..).unwrap_or(&[]));
        let code_off = off + header_size;
        let code = bytes
            .get(code_off..code_off.checked_add(code_size)?)?
            .to_vec();
        let eh_clauses = parse_eh_clauses(bytes.get(off..).unwrap_or(&[]));
        Some(MethodBody {
            code,
            _max_stack: max_stack,
            local_var_sig_tok,
            eh_clauses,
        })
    } else {
        None
    }
}

fn is_dotnet_pe(bytes: &[u8]) -> bool {
    let Some(pe) = rd32(bytes, 0x3c) else {
        return false;
    };
    let pe = pe as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return false;
    }
    let coff = pe + 4;
    let _opt_size = rd16(bytes, coff + 16).unwrap_or(0) as usize;
    let opt = coff + 20;
    let magic = rd16(bytes, opt).unwrap_or(0);
    let (dirs_off, ndirs) = if magic == 0x20b {
        (opt + 112, rd32(bytes, opt + 108).unwrap_or(0) as usize)
    } else if magic == 0x10b {
        (opt + 96, rd32(bytes, opt + 92).unwrap_or(0) as usize)
    } else {
        return false;
    };
    // CLR runtime header is data directory index 14
    if ndirs <= 14 {
        return false;
    }
    let at = dirs_off + 14 * 8;
    let rva = rd32(bytes, at).unwrap_or(0);
    let size = rd32(bytes, at + 4).unwrap_or(0);
    rva != 0 && size != 0
}

fn parse_pe_sections(bytes: &[u8]) -> Result<(u64, u16, Vec<Sec>, usize, u32), String> {
    let pe = rd32(bytes, 0x3c).ok_or("bad DOS header")? as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("not a PE".into());
    }
    let coff = pe + 4;
    let machine = rd16(bytes, coff).ok_or("short COFF")?;
    let nsections = rd16(bytes, coff + 2).unwrap_or(0) as usize;
    let opt_size = rd16(bytes, coff + 16).unwrap_or(0) as usize;
    let opt = coff + 20;
    let magic = rd16(bytes, opt).unwrap_or(0);
    let plus = magic == 0x20b;
    let (image_base, ndirs) = if plus {
        (
            rd64(bytes, opt + 24).unwrap_or(0),
            rd32(bytes, opt + 108).unwrap_or(16),
        )
    } else {
        (
            rd32(bytes, opt + 28).unwrap_or(0) as u64,
            rd32(bytes, opt + 92).unwrap_or(16),
        )
    };
    let sec_off = opt + opt_size;
    let mut secs = Vec::new();
    for i in 0..nsections {
        let base = sec_off + i * 40;
        if base + 40 > bytes.len() {
            break;
        }
        let vsize = rd32(bytes, base + 8).unwrap_or(0) as u64;
        let va = rd32(bytes, base + 12).unwrap_or(0) as u64;
        let raw_size = rd32(bytes, base + 16).unwrap_or(0) as u64;
        let raw_ptr = rd32(bytes, base + 20).unwrap_or(0) as u64;
        secs.push(Sec {
            va,
            vsize,
            raw_ptr,
            raw_size,
        });
    }
    Ok((image_base, machine, secs, opt, ndirs))
}

fn read_clr_header(
    bytes: &[u8],
    secs: &[Sec],
    opt: usize,
    ndirs: u32,
    plus: bool,
) -> Option<(u64, u32)> {
    let dirs_off = if plus { opt + 112 } else { opt + 96 };
    if ndirs <= 14 {
        return None;
    }
    let at = dirs_off + 14 * 8;
    let rva = rd32(bytes, at)? as u64;
    let size = rd32(bytes, at + 4)?;
    if rva == 0 || size == 0 {
        return None;
    }
    // CLR header at rva
    let off = rva_to_off(secs, rva)?;
    let _cb = rd32(bytes, off)?;
    let metadata_rva = rd32(bytes, off + 8)? as u64;
    let metadata_size = rd32(bytes, off + 12)?;
    if metadata_rva == 0 {
        return None;
    }
    Some((metadata_rva, metadata_size))
}

/// 32-byte signature that follows the bundle-header offset in a native
/// apphost: the SHA-256 of ".net core bundle" (dotnet/runtime
/// `src/native/corehost/apphost/bundle_marker.c`). `dotnet publish`
/// patches the preceding 8 bytes (zero in an unbundled apphost) with
/// the offset of the bundle manifest, which sits after the embedded
/// files appended at the end of the host image — the signature is a
/// locator inside the host, not an end-of-file footer.
pub const BUNDLE_SIGNATURE: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// Caps for a parsed single-file bundle manifest: the embedded-file
/// count and each length-prefixed string (bundle id, relative paths).
const MAX_BUNDLE_FILES: i32 = 10_000;
const MAX_BUNDLE_STRING_BYTES: usize = 4096;

/// One embedded file of a .NET single-file bundle, as recorded in the
/// manifest (`FileEntry` in dotnet/runtime's Microsoft.NET.HostModel:
/// offset, size, compressed size in bundle version 6+, type byte, then
/// the relative path). `compressed_size != 0` marks a raw-DEFLATE
/// entry whose stored length is `compressed_size` for `size` bytes of
/// original data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleEntry {
    pub offset: u64,
    pub size: u64,
    pub compressed_size: u64,
    /// `FileType`: 0 Unknown, 1 Assembly, 2 NativeBinary, 3 DepsJson,
    /// 4 RuntimeConfigJson, 5 Symbols.
    pub file_type: u8,
    pub relative_path: String,
}

impl BundleEntry {
    pub fn type_name(&self) -> &'static str {
        match self.file_type {
            1 => "Assembly",
            2 => "NativeBinary",
            3 => "DepsJson",
            4 => "RuntimeConfigJson",
            5 => "Symbols",
            _ => "Unknown",
        }
    }

    pub fn is_compressed(&self) -> bool {
        self.compressed_size != 0
    }

    /// Bytes the entry occupies in the bundle file.
    pub fn stored_len(&self) -> u64 {
        if self.compressed_size != 0 {
            self.compressed_size
        } else {
            self.size
        }
    }

    pub fn file_name(&self) -> &str {
        bundle_file_name(&self.relative_path)
    }
}

/// Header of a .NET single-file bundle manifest (dotnet/runtime
/// `Manifest.Write`): version and file count, the bundle id string,
/// and — from version 2 — the deps.json / runtimeconfig.json locations
/// and flags. Version 1 (.NET Core 3) bundles have neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleHeader {
    pub major_version: u32,
    pub minor_version: u32,
    pub bundle_id: String,
    pub deps_json: Option<(u64, u64)>,
    pub runtimeconfig_json: Option<(u64, u64)>,
    pub flags: u64,
    /// File offset of the manifest start (the patched placeholder value).
    pub header_offset: u64,
}

fn bundle_file_name(path: &str) -> &str {
    path.rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(path)
}

struct BundleReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl BundleReader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self.pos.checked_add(n).ok_or("bundle offset overflow")?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or("bundle manifest truncated")?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        self.take(4)?
            .try_into()
            .map(u32::from_le_bytes)
            .map_err(|_| "bundle read".to_string())
    }

    fn i32(&mut self) -> Result<i32, String> {
        Ok(self.u32()? as i32)
    }

    fn u64(&mut self) -> Result<u64, String> {
        self.take(8)?
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| "bundle read".to_string())
    }

    fn i64(&mut self) -> Result<i64, String> {
        Ok(self.u64()? as i64)
    }

    /// A .NET `BinaryWriter` string: 7-bit-encoded byte length, then
    /// that many UTF-8 bytes (the native host accepts at most a
    /// two-byte length; longer encodings are rejected by the cap).
    fn string(&mut self) -> Result<String, String> {
        let mut len: u32 = 0;
        for i in 0..5 {
            let b = self.u8()?;
            len |= u32::from(b & 0x7F) << (7 * i);
            if b & 0x80 == 0 {
                break;
            }
            if i == 4 {
                return Err("bundle string length encoding too long".into());
            }
        }
        if len == 0 || len as usize > MAX_BUNDLE_STRING_BYTES {
            return Err(format!("bundle string length {len} out of range"));
        }
        let text = String::from_utf8(self.take(len as usize)?.to_vec())
            .map_err(|_| "bundle string is not UTF-8")?;
        if text.contains('\0') {
            return Err("bundle string contains NUL".into());
        }
        Ok(text)
    }
}

fn bundle_location(
    r: &mut BundleReader<'_>,
    header_offset: u64,
) -> Result<Option<(u64, u64)>, String> {
    let offset = r.i64()?;
    let size = r.i64()?;
    if offset < 0 || size < 0 {
        return Err("negative bundle location".into());
    }
    if offset == 0 {
        return Ok(None);
    }
    let end = (offset as u64)
        .checked_add(size as u64)
        .ok_or("bundle location overflow")?;
    if end > header_offset {
        return Err("bundle location runs past the bundle header".into());
    }
    Ok(Some((offset as u64, size as u64)))
}

fn parse_bundle_at(
    bytes: &[u8],
    header_offset: usize,
) -> Result<(BundleHeader, Vec<BundleEntry>), String> {
    let mut r = BundleReader {
        bytes,
        pos: header_offset,
    };
    let major_version = r.u32()?;
    let minor_version = r.u32()?;
    let num_files = r.i32()?;
    // Produced versions are 1 (.NET Core 3), 2 (.NET 5) and 6 (.NET 6+,
    // the first with per-entry compression). The >= 2 / >= 6 field
    // rules below are the writer's, so a later major parses as well.
    if minor_version != 0 || !(major_version == 1 || major_version == 2 || major_version >= 6) {
        return Err(format!(
            "unsupported bundle version {major_version}.{minor_version}"
        ));
    }
    if !(1..=MAX_BUNDLE_FILES).contains(&num_files) {
        return Err(format!("bundle file count {num_files} out of range"));
    }
    let bundle_id = r.string()?;
    let (deps_json, runtimeconfig_json, flags) = if major_version >= 2 {
        let deps = bundle_location(&mut r, header_offset as u64)?;
        let config = bundle_location(&mut r, header_offset as u64)?;
        (deps, config, r.u64()?)
    } else {
        (None, None, 0)
    };
    let mut entries = Vec::with_capacity(num_files as usize);
    for _ in 0..num_files {
        let offset = r.i64()?;
        let size = r.i64()?;
        let compressed_size = if major_version >= 6 { r.i64()? } else { 0 };
        let file_type = r.u8()?;
        let relative_path = r.string()?;
        if offset <= 0 || size < 0 || compressed_size < 0 || file_type > 5 {
            return Err(format!("invalid bundle entry '{relative_path}'"));
        }
        let entry = BundleEntry {
            offset: offset as u64,
            size: size as u64,
            compressed_size: compressed_size as u64,
            file_type,
            relative_path,
        };
        let end = entry
            .stored_len()
            .checked_add(entry.offset)
            .ok_or("bundle entry offset overflow")?;
        if end > header_offset as u64 {
            return Err(format!(
                "bundle entry '{}' runs past the bundle header",
                entry.relative_path
            ));
        }
        entries.push(entry);
    }
    Ok((
        BundleHeader {
            major_version,
            minor_version,
            bundle_id,
            deps_json,
            runtimeconfig_json,
            flags,
            header_offset: header_offset as u64,
        },
        entries,
    ))
}

/// Ranges worth searching for the bundle signature: the PE header span
/// and section raw data (where the apphost placeholder lives), so the
/// appended bundle payload is not scanned. Non-PE input (or a PE
/// without sections) falls back to the whole slice.
fn bundle_search_ranges(bytes: &[u8]) -> Vec<(usize, usize)> {
    if let Ok((_, _, secs, _, _)) = parse_pe_sections(bytes)
        && secs.iter().any(|s| s.raw_size > 0)
    {
        let mut header_end = bytes.len();
        for s in &secs {
            if s.raw_size > 0 {
                header_end = header_end.min(s.raw_ptr as usize);
            }
        }
        let mut ranges = vec![(0, header_end.min(bytes.len()))];
        for s in &secs {
            let start = s.raw_ptr as usize;
            let end = start.saturating_add(s.raw_size as usize).min(bytes.len());
            if start < end {
                ranges.push((start, end));
            }
        }
        return ranges;
    }
    vec![(0, bytes.len())]
}

/// Parse a .NET single-file bundle manifest from `bytes`: find the
/// signature, read the header offset patched in front of it, and parse
/// the manifest there (`Bundler.IsBundle` + `Manifest` in
/// dotnet/runtime). Every signature occurrence is tried; the first
/// whose offset yields a fully valid manifest wins, so a plain
/// apphost (offset 0) or coincidental signature bytes are rejected.
pub fn parse_bundle_with_header(bytes: &[u8]) -> Result<(BundleHeader, Vec<BundleEntry>), String> {
    let mut err = "bundle signature not found".to_string();
    for (start, end) in bundle_search_ranges(bytes) {
        let window_end = end.saturating_sub(BUNDLE_SIGNATURE.len() - 1);
        let mut pos = start;
        while pos < window_end {
            let Some(rel) = bytes[pos..window_end]
                .iter()
                .position(|&b| b == BUNDLE_SIGNATURE[0])
            else {
                break;
            };
            pos += rel;
            if pos >= 8
                && bytes.get(pos..pos + BUNDLE_SIGNATURE.len()) == Some(&BUNDLE_SIGNATURE[..])
                && let Some(offset) = rd64(bytes, pos - 8)
                && offset > 0
                && (offset as usize) < bytes.len()
            {
                match parse_bundle_at(bytes, offset as usize) {
                    Ok(parsed) => return Ok(parsed),
                    Err(e) => err = e,
                }
            }
            pos += 1;
        }
    }
    Err(err)
}

/// The embedded-file entries of the single-file bundle in `bytes`, or
/// an error if `bytes` carries no valid bundle manifest.
pub fn parse_bundle(bytes: &[u8]) -> Result<Vec<BundleEntry>, String> {
    Ok(parse_bundle_with_header(bytes)?.1)
}

fn has_pe_signature(bytes: &[u8]) -> bool {
    let Some(pe) = rd32(bytes, 0x3c) else {
        return false;
    };
    let pe = pe as usize;
    bytes.get(pe..pe + 4) == Some(b"PE\0\0")
}

fn bundle_entry_bytes<'a>(bytes: &'a [u8], entry: &BundleEntry) -> Option<&'a [u8]> {
    if entry.is_compressed() {
        return None;
    }
    let start = entry.offset as usize;
    let end = start.checked_add(entry.size as usize)?;
    bytes.get(start..end)
}

fn strip_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let cut = s.len().checked_sub(suffix.len())?;
    let tail = s.get(cut..)?;
    if tail.eq_ignore_ascii_case(suffix) {
        s.get(..cut)
    } else {
        None
    }
}

/// The app assembly of the bundle: the `.dll` named after the
/// runtimeconfig/deps entry (or the host file name), else the first
/// stored CLR assembly, else the first assembly entry. Version 1
/// bundles record every entry as Unknown, so name matching does the
/// work there.
fn choose_bundle_entrypoint(
    entries: &[BundleEntry],
    bytes: &[u8],
    path: Option<&PathBuf>,
) -> Option<usize> {
    let mut wanted: Vec<String> = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        let stem = if entry.file_type == 4 {
            strip_suffix_ci(name, ".runtimeconfig.json")
        } else if entry.file_type == 3 {
            strip_suffix_ci(name, ".deps.json")
        } else if strip_suffix_ci(name, ".runtimeconfig.json").is_some() {
            strip_suffix_ci(name, ".runtimeconfig.json")
        } else {
            strip_suffix_ci(name, ".deps.json")
        };
        if let Some(stem) = stem
            && !stem.is_empty()
        {
            wanted.push(format!("{stem}.dll").to_lowercase());
        }
    }
    if let Some(stem) = path
        .and_then(|p| p.file_stem())
        .map(|s| s.to_string_lossy().into_owned())
        && !stem.is_empty()
    {
        wanted.push(format!("{stem}.dll").to_lowercase());
    }
    for name in &wanted {
        for (i, entry) in entries.iter().enumerate() {
            if matches!(entry.file_type, 0 | 1) && entry.file_name().to_lowercase() == *name {
                return Some(i);
            }
        }
    }
    for (i, entry) in entries.iter().enumerate() {
        if matches!(entry.file_type, 0 | 1)
            && let Some(data) = bundle_entry_bytes(bytes, entry)
            && is_dotnet_pe(data)
        {
            return Some(i);
        }
    }
    entries
        .iter()
        .position(|e| e.file_type == 1 || e.file_type == 0)
}

fn bundle_only_database(title: String, path: Option<PathBuf>, messages: Vec<String>) -> Database {
    let mut db = Database::new(&title, ".NET single-file bundle (apphost)");
    db.path = path;
    db.format = "dotnet".to_string();
    db.isa = "cil".to_string();
    db.entry = 0;
    db.load_messages = messages;
    db
}

/// Load a single-file bundle through its entrypoint assembly: the
/// inner assembly is parsed with the shared `super::load` pipeline and
/// its database returned, preceded by a listing of every bundle entry.
/// A compressed entrypoint is raw-DEFLATE inflated (`super::inflate`)
/// and loaded the same way when the inflated length matches the
/// manifest size; anything else is listed only.
fn load_bundle(
    bytes: &[u8],
    path: Option<PathBuf>,
    header: &BundleHeader,
    entries: &[BundleEntry],
) -> Result<Database, String> {
    let title = path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle".to_string());
    let mut messages = vec![format!(
        "[dotnet-bundle] .NET single-file bundle v{}.{} id={} files={} header_offset={} flags=0x{:x}",
        header.major_version,
        header.minor_version,
        header.bundle_id,
        entries.len(),
        header.header_offset,
        header.flags
    )];
    if let Some((offset, size)) = header.deps_json {
        messages.push(format!(
            "[dotnet-bundle] deps.json at offset {offset} ({size} bytes)"
        ));
    }
    if let Some((offset, size)) = header.runtimeconfig_json {
        messages.push(format!(
            "[dotnet-bundle] runtimeconfig.json at offset {offset} ({size} bytes)"
        ));
    }
    for entry in entries {
        messages.push(format!(
            "[dotnet-bundle]   {} type={} offset={} size={} compressed_size={}",
            entry.relative_path,
            entry.type_name(),
            entry.offset,
            entry.size,
            entry.compressed_size
        ));
    }
    let Some(index) = choose_bundle_entrypoint(entries, bytes, path.as_ref()) else {
        messages.push("[dotnet-bundle] no entrypoint assembly entry found; listed only".into());
        return Ok(bundle_only_database(title, path, messages));
    };
    let entry = &entries[index];
    messages.push(format!(
        "[dotnet-bundle] entrypoint assembly '{}'",
        entry.relative_path
    ));
    let inner_cow: std::borrow::Cow<'_, [u8]> = if entry.is_compressed() {
        let start = entry.offset as usize;
        let Some(stored) = start
            .checked_add(entry.compressed_size as usize)
            .and_then(|end| bytes.get(start..end))
        else {
            messages.push(format!(
                "[dotnet-bundle] entrypoint '{}' lies outside the bundle; listed only",
                entry.relative_path
            ));
            return Ok(bundle_only_database(title, path, messages));
        };
        match super::inflate::inflate(stored) {
            Ok(data) if data.len() as u64 == entry.size => {
                messages.push(format!(
                    "[dotnet-bundle] entrypoint '{}' is DEFLATE-compressed ({} stored -> {} bytes); inflated",
                    entry.relative_path, entry.compressed_size, entry.size
                ));
                std::borrow::Cow::Owned(data)
            }
            Ok(data) => {
                messages.push(format!(
                    "[dotnet-bundle] entrypoint '{}' inflated to {} bytes, manifest says {}; listed only",
                    entry.relative_path,
                    data.len(),
                    entry.size
                ));
                return Ok(bundle_only_database(title, path, messages));
            }
            Err(e) => {
                messages.push(format!(
                    "[dotnet-bundle] entrypoint '{}' DEFLATE inflate failed ({e}); listed only",
                    entry.relative_path
                ));
                return Ok(bundle_only_database(title, path, messages));
            }
        }
    } else {
        match bundle_entry_bytes(bytes, entry) {
            Some(data) => std::borrow::Cow::Borrowed(data),
            None => {
                messages.push(format!(
                    "[dotnet-bundle] entrypoint '{}' lies outside the bundle; listed only",
                    entry.relative_path
                ));
                return Ok(bundle_only_database(title, path, messages));
            }
        }
    };
    let inner: &[u8] = &inner_cow;
    if parse_bundle(inner).is_ok() {
        messages.push(format!(
            "[dotnet-bundle] entrypoint '{}' is itself a bundle; not recursing",
            entry.relative_path
        ));
        return Ok(bundle_only_database(title, path, messages));
    }
    let inner_path = path
        .clone()
        .or_else(|| Some(PathBuf::from(entry.file_name())));
    match super::load(inner, inner_path) {
        Ok(mut db) if db.format != "raw" => {
            db.path = path;
            let mut all = messages;
            all.extend(db.load_messages);
            db.load_messages = all;
            Ok(db)
        }
        Ok(_) => {
            messages.push(format!(
                "[dotnet-bundle] entrypoint '{}' is not a recognised format; listed only",
                entry.relative_path
            ));
            Ok(bundle_only_database(title, path, messages))
        }
        Err(e) => {
            messages.push(format!(
                "[dotnet-bundle] failed to load entrypoint '{}': {e}; listed only",
                entry.relative_path
            ));
            Ok(bundle_only_database(title, path, messages))
        }
    }
}

impl BinaryFormat for DotNetLoader {
    fn id(&self) -> &'static str {
        "dotnet"
    }
    fn name(&self) -> &'static str {
        ".NET / CIL (ECMA-335)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        // A single-file apphost is a native PE (no CLR directory) with a
        // bundle manifest patched into it; detect it here, ahead of the
        // PE loader, so the inner assembly is what gets loaded.
        is_dotnet_pe(bytes) || (has_pe_signature(bytes) && parse_bundle(bytes).is_ok())
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if let Ok((header, entries)) = parse_bundle_with_header(bytes) {
            return load_bundle(bytes, path, &header, &entries);
        }
        let (image_base, machine, secs, opt, ndirs) = parse_pe_sections(bytes)?;
        let magic = rd16(bytes, opt).unwrap_or(0);
        let plus = magic == 0x20b;
        let (metadata_rva, metadata_size) =
            read_clr_header(bytes, &secs, opt, ndirs, plus).ok_or("missing CLR metadata header")?;
        let meta = parse_metadata(bytes, &secs, metadata_rva, metadata_size as usize)?;

        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "dotnet".to_string());
        let arch = match machine {
            0x8664 => "MetaPC (x86-64) .NET",
            0x014c => "Intel 80386 .NET",
            0xAA64 => "ARM64 .NET",
            _ => ".NET (ECMA-335)",
        };
        let mut db = Database::new(&title, arch);
        db.path = path;
        db.format = self.id().to_string();
        db.isa = "cil".to_string();
        db.entry = 0;
        // Keep the #US heap where decompile_cil can reach it when it
        // renders ldstr operands that still carry their raw token.
        if !meta.us.is_empty() {
            db.debug_sections
                .push((US_HEAP_SECTION.to_string(), meta.us.clone()));
        }
        // Rendered generic instantiations for raw MethodSpec/TypeSpec
        // tokens, the same channel as the #US heap above: tokens whose
        // signatures do not parse store nothing and keep the plain
        // token rendering in the frontend.
        let mut generic_section = Vec::new();
        for row in 1..=rows(&meta, 0x2B) {
            if let Some(name) = resolve_methodspec(&meta, row) {
                encode_generic_record(&mut generic_section, 0x2B00_0000 | row, &name);
            }
        }
        for row in 1..=rows(&meta, 0x1B) {
            if let Some(name) = resolve_typespec(&meta, row, 0) {
                encode_generic_record(&mut generic_section, 0x1B00_0000 | row, &name);
            }
        }
        if !generic_section.is_empty() {
            db.debug_sections
                .push((GENERIC_TOKENS_SECTION.to_string(), generic_section));
        }
        // Method signature blobs for CIL call argument counting, the
        // same channel as the #GEN records above: MethodDef (0x06),
        // MemberRef (0x0A) and StandAloneSig (0x11, the calli helper)
        // tokens carry their own blob; a MethodSpec (0x2B) token
        // carries the MethodOrMemberRef target's blob, its own blob
        // holding only generic arguments. Rows that do not parse, or
        // whose blob is empty, store nothing.
        let mut sig_section = Vec::new();
        for row in 1..=rows(&meta, 6) {
            if let Some(mdef) = read_methoddef(&meta, row) {
                if let Some(sig) = meta.blob(mdef._sig).filter(|b| !b.is_empty()) {
                    crate::decompilers::cil::encode_method_sig_record(
                        &mut sig_section,
                        0x0600_0000 | row,
                        sig,
                    );
                }
            }
        }
        for row in 1..=rows(&meta, 10) {
            if let Some(mref) = read_memberref(&meta, row) {
                if !mref._sig_blob.is_empty() {
                    crate::decompilers::cil::encode_method_sig_record(
                        &mut sig_section,
                        0x0A00_0000 | row,
                        &mref._sig_blob,
                    );
                }
            }
        }
        for row in 1..=rows(&meta, 0x11) {
            if let Some(sig) = read_standalone_sig(&meta, row)
                .and_then(|idx| meta.blob(idx))
                .filter(|b| !b.is_empty())
            {
                crate::decompilers::cil::encode_method_sig_record(
                    &mut sig_section,
                    0x1100_0000 | row,
                    sig,
                );
            }
        }
        for row in 1..=rows(&meta, 0x2B) {
            let Some(spec) = read_methodspec(&meta, row) else {
                continue;
            };
            let target_row = spec.method >> 1;
            let sig = match spec.method & 0x1 {
                0 => read_methoddef(&meta, target_row)
                    .and_then(|m| meta.blob(m._sig).map(|b| b.to_vec())),
                1 => read_memberref(&meta, target_row).map(|m| m._sig_blob),
                _ => None,
            };
            if let Some(sig) = sig.filter(|b| !b.is_empty()) {
                crate::decompilers::cil::encode_method_sig_record(
                    &mut sig_section,
                    0x2B00_0000 | row,
                    &sig,
                );
            }
        }
        if !sig_section.is_empty() {
            db.debug_sections.push((
                crate::decompilers::cil::METHOD_SIG_SECTION.to_string(),
                sig_section,
            ));
        }

        // Add PE sections as segments for context/strings.
        let pe = rd32(bytes, 0x3c).unwrap_or(0) as usize;
        let coff = pe + 4;
        let nsections = rd16(bytes, coff + 2).unwrap_or(0) as usize;
        let opt_size = rd16(bytes, coff + 16).unwrap_or(0) as usize;
        let sec_off = opt + opt_size;
        for i in 0..nsections {
            let base = sec_off + i * 40;
            if base + 40 > bytes.len() {
                continue;
            }
            let name_bytes = bytes.get(base..base + 8).unwrap_or(&[]);
            let name = String::from_utf8_lossy(name_bytes)
                .trim_end_matches('\0')
                .to_string();
            let vsize = rd32(bytes, base + 8).unwrap_or(0) as u64;
            let va = rd32(bytes, base + 12).unwrap_or(0) as u64;
            let raw_size = rd32(bytes, base + 16).unwrap_or(0) as u64;
            let raw_ptr = rd32(bytes, base + 20).unwrap_or(0) as u64;
            let chars = rd32(bytes, base + 36).unwrap_or(0);
            let mut data = bytes
                .get(raw_ptr as usize..(raw_ptr + raw_size) as usize)
                .map(|s| s.to_vec())
                .unwrap_or_default();
            if (vsize as usize) > data.len() {
                let want = (vsize as usize).min(data.len() + MAX_ZERO_PAD_BYTES);
                data.resize(want, 0);
            }
            db.segments.push(segment(
                &name,
                image_base + va,
                data,
                raw_ptr,
                chars & 0x2000_0000 != 0,
                chars & 0x8000_0000 != 0,
            ));
        }

        // Build methods
        let method_count = rows(&meta, 6);
        let mut functions: Vec<Function> = Vec::new();
        for row in 1..=method_count {
            let Some(mdef) = read_methoddef(&meta, row) else {
                continue;
            };
            if mdef.rva == 0 {
                continue;
            }
            let owner = method_owner_name(&meta, row).unwrap_or_else(|| "<Module>".to_string());
            let name = format!("{}.{}", owner, mdef.name);
            let addr = image_base + mdef.rva as u64;
            let body = match parse_method_body(bytes, &secs, mdef.rva) {
                Some(b) => b,
                None => {
                    db.load_messages.push(format!(
                        "[dotnet] failed to parse method body {name} @ RVA 0x{:X}",
                        mdef.rva
                    ));
                    continue;
                }
            };
            let mut instructions = crate::isa::cil::sweep(&body.code, addr);
            // Resolve token operands to friendly names
            for ins in &mut instructions {
                let op = ins.operands.trim().to_string();
                if let Some(tok_val) = parse_token_operand(&op) {
                    let resolved = resolve_token(&meta, tok_val);
                    if !resolved.is_empty() && !resolved.starts_with("token_0x") {
                        ins.comment = Some(format!("; 0x{tok_val:08X}"));
                        ins.operands = resolved;
                    }
                }
            }
            let end = instructions
                .last()
                .map(|i| i.addr + i.bytes.len() as u64)
                .unwrap_or(addr + body.code.len() as u64);
            let mut func = Function {
                addr,
                end,
                name: name.clone(),
                instructions,
                pseudo: Vec::new(),
                prototype: format!("void {name}()"),
                debug_locals: Vec::new(),
                library: None,
            };
            // Resolve EH catch types and store the clauses where the
            // CIL frontend reaches them (the `#EH` debug section, the
            // same channel as the `#US` heap above), before decompiling.
            let local_var_sig_tok = body.local_var_sig_tok;
            let mut eh_clauses = body.eh_clauses;
            for clause in &mut eh_clauses {
                if clause.is_catch() && clause.token_or_filter_offset != 0 {
                    let resolved = resolve_token(&meta, clause.token_or_filter_offset);
                    if !resolved.is_empty() && !resolved.starts_with("token_0x") {
                        clause.catch_type = Some(resolved);
                    }
                }
            }
            if !eh_clauses.is_empty() {
                match db
                    .debug_sections
                    .iter_mut()
                    .find(|(n, _)| n == EH_CLAUSES_SECTION)
                {
                    Some((_, section)) => encode_eh_record(section, addr, &eh_clauses),
                    None => {
                        let mut section = Vec::new();
                        encode_eh_record(&mut section, addr, &eh_clauses);
                        db.debug_sections
                            .push((EH_CLAUSES_SECTION.to_string(), section));
                    }
                }
            }
            // Resolve the fat header's local signature and store the
            // types where the CIL frontend reaches them (the `#LOCALS`
            // debug section, the same channel as the `#EH` clauses
            // above), before decompiling. Tiny headers carry token 0
            // and store nothing.
            if local_var_sig_tok != 0 {
                if let Some(local_types) = resolve_local_sig(&meta, local_var_sig_tok) {
                    match db
                        .debug_sections
                        .iter_mut()
                        .find(|(n, _)| n == LOCAL_TYPES_SECTION)
                    {
                        Some((_, section)) => encode_local_record(section, addr, &local_types),
                        None => {
                            let mut section = Vec::new();
                            encode_local_record(&mut section, addr, &local_types);
                            db.debug_sections
                                .push((LOCAL_TYPES_SECTION.to_string(), section));
                        }
                    }
                }
            }
            // decompile to C#-like pseudocode
            func.pseudo = crate::decompilers::cil::decompile_cil(&db, &func);
            if let Some(first) = func.pseudo.first() {
                func.prototype = first.text.clone();
            }
            functions.push(func);
        }

        db.functions = functions;
        db.load_messages.push(format!(
            "[dotnet] parsed {} methods (CIL).",
            db.functions.len()
        ));
        // P/Invoke (ImplMap): the forwarded methods have RVA 0, so the
        // loop above skipped them before any `Function` was built and
        // there is no function to annotate (a stub at `image_base`
        // would collide with the PE headers). Surface each mapping as
        // a load message and an address-less import instead.
        let pinvokes = resolve_pinvokes(&meta);
        for imp in pinvokes.iter().take(MAX_PINVOKE_LINES) {
            db.load_messages.push(imp.line());
        }
        if pinvokes.len() > MAX_PINVOKE_LINES {
            db.load_messages.push(format!(
                "[dotnet] P/Invoke: {} more not shown",
                pinvokes.len() - MAX_PINVOKE_LINES
            ));
        }
        for imp in &pinvokes {
            let name = imp.import_display_name();
            if !name.is_empty() && !db.imports.iter().any(|i| i.name == name) {
                db.imports.push(Import { name, addr: None });
            }
        }
        // Assembly references (AssemblyRef): assembly identities, not
        // symbols, so they surface only as the summary message (see
        // `assembly_reference_summary`), with no `imports` entries.
        let (assembly_refs, assembly_ref_error) = resolve_assemblyrefs(&meta);
        if let Some(line) = assembly_reference_summary(&assembly_refs) {
            db.load_messages.push(line);
        }
        if let Some(message) = assembly_ref_error {
            db.load_messages.push(message);
        }
        // #US texts also surface via the UTF-16 strings scan in finalize
        // for ASCII-range strings; the heap itself is kept above for
        // token resolution.
        let _ = method_count;
        Ok(db)
    }
}

fn parse_token_operand(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
        && h.len() == 8
    {
        return u32::from_str_radix(h, 16).ok();
    }
    None
}
