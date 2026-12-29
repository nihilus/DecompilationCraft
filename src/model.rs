//! The loaded database: segments, functions with instructions and
//! pseudocode lines, imports, strings and local types.
//!
//! Both the curated demo database (`crate::sample`) and a real ELF file
//! (`crate::elf`) produce this same model, so every view renders them the
//! same way.

use std::path::PathBuf;

/// What an instruction does, for colouring and for the lifter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstrKind {
    Normal,
    Call,
    Jump,
    CondJump,
    Ret,
    Nop,
}

/// One decoded instruction.
#[derive(Clone, Debug)]
pub struct Instruction {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    /// IDA-style right-hand comment (`; var_8 = -8`, `; "Usage: ..."`).
    pub comment: Option<String>,
    /// Absolute branch/call target, when the instruction has one.
    pub target: Option<u64>,
    /// Absolute target of a RIP-relative memory operand, when present.
    pub rip_target: Option<u64>,
    pub kind: InstrKind,
}

impl Instruction {
    pub fn new(addr: u64, bytes: Vec<u8>, mnemonic: &str, operands: &str) -> Self {
        let kind = classify(mnemonic);
        Self {
            addr,
            bytes,
            mnemonic: mnemonic.to_string(),
            operands: operands.to_string(),
            comment: None,
            target: None,
            rip_target: None,
            kind,
        }
    }

    pub fn text(&self) -> String {
        if self.operands.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands)
        }
    }

    pub fn bytes_hex(&self) -> String {
        self.bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

pub fn classify_kind(mnemonic: &str) -> InstrKind {
    classify(mnemonic)
}

fn classify(mnemonic: &str) -> InstrKind {
    let m = ["repne ", "repe ", "rep "]
        .iter()
        .find_map(|p| mnemonic.strip_prefix(p))
        .unwrap_or(mnemonic)
        .trim();
    match m {
        "call" => InstrKind::Call,
        "jmp" => InstrKind::Jump,
        "ret" | "iret" | "iretq" => InstrKind::Ret,
        "nop" | "endbr64" | "endbr32" => InstrKind::Nop,
        _ if is_cond_jump(m) => InstrKind::CondJump,
        _ => InstrKind::Normal,
    }
}

fn is_cond_jump(m: &str) -> bool {
    matches!(
        m,
        "jo" | "jno"
            | "jb"
            | "jnb"
            | "jbe"
            | "jnbe"
            | "js"
            | "jns"
            | "jp"
            | "jnp"
            | "jl"
            | "jnl"
            | "jle"
            | "jnle"
            | "jz"
            | "je"
            | "jnz"
            | "jne"
            | "loop"
            | "loope"
            | "loopne"
            | "jecxz"
            | "jrcxz"
    )
}

/// One line of Hex-Rays style pseudocode. `text` holds no leading indent;
/// `indent` is a nesting level, rendered as `indent_width` spaces per
/// level (two by default, like the real decompiler).
#[derive(Clone, Debug)]
pub struct PseudoLine {
    pub indent: u8,
    pub text: String,
    /// Instruction address this line was lifted from, for cursor sync.
    pub addr: Option<u64>,
}

impl PseudoLine {
    pub fn new(indent: u8, text: impl Into<String>, addr: Option<u64>) -> Self {
        Self {
            indent,
            text: text.into(),
            addr,
        }
    }

    pub fn plain(&self) -> String {
        format!(
            "{}{}",
            " ".repeat(self.indent as usize * crate::decompiler::options::indent_width()),
            self.text
        )
    }
}

/// A mapped memory region (a PT_LOAD segment, or a synthetic demo segment).
#[derive(Clone, Debug)]
pub struct Segment {
    pub name: String,
    pub addr: u64,
    pub data: Vec<u8>,
    pub file_offset: u64,
    pub executable: bool,
    pub writable: bool,
}

impl Segment {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.addr && addr < self.addr + self.data.len() as u64
    }

    pub fn end(&self) -> u64 {
        self.addr + self.data.len() as u64
    }
}

/// One imported function (PLT entry or dynamic symbol).
#[derive(Clone, Debug)]
pub struct Import {
    pub name: String,
    /// PLT stub address, when known.
    pub addr: Option<u64>,
}

/// One script-added cross-reference (`add_cref`), merged with the
/// instruction-derived refs by the scripting hosts. `ty` is the
/// IDA `fl_*`/`dr_*` code as given; `iscode` follows it.
#[derive(Clone, Debug)]
pub struct ExtraXref {
    pub frm: u64,
    pub to: u64,
    pub ty: u64,
    pub iscode: bool,
}

/// How a printable data string is delimited and encoded.
///
/// `C` is the default so legacy/project strings without kind info keep
/// their NUL-terminated interpretation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StringKind {
    /// NUL-terminated byte string.
    #[default]
    C,
    /// Pascal/Free Pascal ShortString: `[u8 len][len bytes]`.
    PascalShort,
    /// Delphi/FPC AnsiString: `[u32 codepage][u32 len]` at `addr-8`.
    DelphiAnsi,
    /// Delphi/FPC UnicodeString or WideString: UTF-16LE with length header.
    DelphiWide,
    /// UTF-16LE ASCII-range run without a length header.
    Utf16Le,
    /// Undetermined byte run.
    Raw,
}

/// A decoded string together with its kind and byte extent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedString {
    pub text: String,
    /// Bytes consumed from the queried address (ShortString includes its length byte).
    pub consumed: usize,
    pub kind: StringKind,
    /// Delphi/FPC codepage from the header, when present.
    pub encoding: Option<u32>,
}

/// A printable string found in a readable segment.
#[derive(Clone, Debug, Default)]
pub struct DataString {
    pub addr: u64,
    pub text: String,
    pub kind: StringKind,
    pub encoding: Option<u32>,
}

impl StringKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StringKind::C => "C",
            StringKind::PascalShort => "PascalShort",
            StringKind::DelphiAnsi => "DelphiAnsi",
            StringKind::DelphiWide => "DelphiWide",
            StringKind::Utf16Le => "Utf16Le",
            StringKind::Raw => "Raw",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "PascalShort" => StringKind::PascalShort,
            "DelphiAnsi" => StringKind::DelphiAnsi,
            "DelphiWide" => StringKind::DelphiWide,
            "Utf16Le" => StringKind::Utf16Le,
            "Raw" => StringKind::Raw,
            _ => StringKind::C,
        }
    }
}

pub(crate) const MAX_PASCAL_STRING_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MIN_PASCAL_TEXT_LEN: usize = 2;
pub(crate) const MIN_SCAN_PASCAL_LEN: usize = 4;
const MIN_PRINTABLE_PERCENT: usize = 80;
pub(crate) const MAX_SCAN_PASCAL_LEN: usize = 4096;

fn is_text_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

pub(crate) fn plausible_codepage(cp: u32) -> bool {
    matches!(
        cp,
        0 | 437 | 850 | 852 | 866 | 932 | 936 | 949 | 950 | 1200 | 1250
            ..=1258 | 20127 | 28591 | 65001
    )
}

/// Length of a valid printable UTF-8 character starting at `bytes[0]`.
fn utf8_printable_len(bytes: &[u8]) -> Option<usize> {
    let b = *bytes.first()?;
    if b < 0x80 {
        return None;
    }
    let width = if b >= 0xf0 {
        4
    } else if b >= 0xe0 {
        3
    } else if b >= 0xc0 {
        2
    } else {
        return None;
    };
    if width > bytes.len() {
        return None;
    }
    let s = std::str::from_utf8(&bytes[..width]).ok()?;
    let c = s.chars().next()?;
    (!c.is_control() && c.len_utf8() == width).then_some(width)
}

/// Decode single-byte text under a Delphi/FPC codepage. UTF-8 is decoded
/// strictly; other codepages accept printable ASCII plus Latin-1 supplement
/// bytes (0xA0..=0xFF). Control bytes and invalid UTF-8 break the string.
pub(crate) fn decode_ansi_bytes(bytes: &[u8], cp: u32) -> Option<String> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut ascii_printable = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if is_text_byte(b) {
            out.push(b);
            ascii_printable += 1;
            i += 1;
        } else if cp == 65001 {
            let w = utf8_printable_len(&bytes[i..])?;
            out.extend_from_slice(&bytes[i..i + w]);
            i += w;
        } else if b >= 0xa0 {
            out.push(b);
            i += 1;
        } else {
            return None;
        }
    }
    if ascii_printable * 100 < bytes.len() * MIN_PRINTABLE_PERCENT {
        return None;
    }
    String::from_utf8(out).ok()
}

/// Decode UTF-16LE bytes into printable text; reject control characters and
/// unpaired surrogates, and require a printable ASCII majority.
pub(crate) fn decode_utf16le(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let text = String::from_utf16(&units).ok()?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return None;
    }
    let ascii = text
        .chars()
        .filter(|c| c.is_ascii_graphic() || matches!(c, '\t' | '\n' | '\r'))
        .count();
    if ascii * 100 < text.chars().count() * MIN_PRINTABLE_PERCENT {
        return None;
    }
    Some(text)
}

/// A struct shown in the Data Type Manager pane.
#[derive(Clone, Debug)]
pub struct LocalType {
    pub name: String,
    pub size: usize,
    /// (type, name, byte offset)
    pub fields: Vec<(String, String, usize)>,
}

/// One function: listing instructions plus lifted pseudocode.
#[derive(Clone, Debug)]
pub struct Function {
    pub addr: u64,
    pub end: u64,
    pub name: String,
    pub instructions: Vec<Instruction>,
    pub pseudo: Vec<PseudoLine>,
    /// Full prototype line, e.g. the first pseudocode line.
    pub prototype: String,
    /// Local variable names from DWARF/PDB debug info, when present.
    pub debug_locals: Vec<String>,
    /// LibMatch/library identification (`name`, module) when matched.
    pub library: Option<(String, String)>,
}

impl Function {
    pub fn size(&self) -> u64 {
        self.end.saturating_sub(self.addr)
    }

    pub fn is_entry(&self, entry: u64) -> bool {
        self.addr == entry
    }
}

/// The whole opened database.
#[derive(Clone, Debug)]
pub struct Database {
    pub title: String,
    pub path: Option<PathBuf>,
    pub arch: String,
    pub entry: u64,
    pub segments: Vec<Segment>,
    pub functions: Vec<Function>,
    pub imports: Vec<Import>,
    /// Script-added cross-references (`add_cref` in `--python` mode),
    /// on top of the refs derived from instructions. Serialized in
    /// project files as `xref` lines; older files load with none.
    pub extra_xrefs: Vec<ExtraXref>,
    /// Defined data symbols (addr, name): OBJECT/NOTYPE symbols, for
    /// naming RIP-relative data operands.
    pub data_symbols: Vec<(u64, String)>,
    /// Typed globals recovered for data addresses `(addr, type text)`,
    /// such as RTTI vtables bound to `<Class>_vtable`. Transient like
    /// `recovered_prototypes`; not serialized.
    pub data_types: Vec<(u64, String)>,
    /// Unified virtual-dispatch / method-slot bindings recovered from
    /// C++ vtables/vftables and Objective-C method lists. Serialized in
    /// project files as `dispatch` lines; older files load with none and
    /// `rtti::dispatch::collect_dispatch` still derives sites from markers.
    pub dispatch_sites: Vec<crate::disassembly::rtti::dispatch::DispatchSite>,
    /// GOT slot VA -> symbol name, from GLOB_DAT/JUMP_SLOT relocations.
    /// Consulted only by the annotator for RIP-relative operands;
    /// `name_for_addr` deliberately does not use it.
    pub got_names: Vec<(u64, String)>,
    pub strings: Vec<DataString>,
    pub local_types: Vec<LocalType>,
    /// DWARF enumerator `(name, value)` pairs, first-seen by name.
    /// Enum grouping lives in the matching `local_types` entry
    /// (enumerators as fields, cheader-style). Not serialized in
    /// project files: a save/load round-trip drops this list.
    pub enumerators: Vec<(String, i64)>,
    /// ISA id from the registry (`isa::`): `x86_64`, `aarch64`, ...
    pub isa: String,
    /// Format id from the registry (`formats::`): `elf`, `pe`, `raw`, ...
    pub format: String,
    /// Detected compiler (e.g. "GCC 13.2.0", "clang 17.0.0", "MSVC").
    pub compiler: Option<String>,
    /// Detected assembler (e.g. "GNU AS").
    pub assembler: Option<String>,
    /// Detected/assumed calling convention / ABI name.
    pub calling_convention: Option<String>,
    /// Raw ELF header `e_flags`, when loaded from ELF. Drives ABI
    /// variant selection (ARM hard/soft float, MIPS o32/o64/n32/n64).
    pub elf_abi_flags: Option<u32>,
    /// PDB path from a PE CodeView record, when present.
    pub pdb_path: Option<String>,
    /// Debug sections by short name (`debug_info`, ...), for `symbols::`.
    pub debug_sections: Vec<(String, Vec<u8>)>,
    /// Per-function DWARF frame facts (formal parameters, local
    /// variables, variable types, resolved frame base), keyed by
    /// function entry address. Kept separate from
    /// `Function::debug_locals` so formal parameters are never
    /// conflated with local variables.
    pub dwarf_frame: std::collections::HashMap<u64, crate::symbols::dwarf::DwarfFrameInfo>,
    /// Address -> `file:line` from DWARF line programs, when parsed.
    pub line_info: std::collections::HashMap<u64, String>,
    /// DWARF `DW_TAG_inlined_subroutine` records with resolved call sites,
    /// nesting chains and simple constant arguments, used to annotate
    /// decompiled pseudocode at the inline range's start address.
    pub dwarf_inlined: Vec<crate::symbols::dwarf::InlinedFunction>,
    /// Prototypes supplied by LibMatch/built-in catalogue or call-site
    /// evidence, keyed by function entry address. Transient (not
    /// serialized): lets debug/header prototypes keep priority while the
    /// decompiler renders the recovered declaration.
    pub recovered_prototypes: std::collections::HashMap<u64, String>,
    /// Language and calling convention `(lang, conv)` for recovered
    /// prototypes, used for call-site confidence and prototype rendering.
    pub recovered_signature_meta: std::collections::HashMap<u64, (String, String)>,
    /// Rendered Java method signatures recovered from JVM `Signature`
    /// attributes (JVMS §4.7.9), keyed by method entry address. Transient:
    /// populated by `formats::java`, empty for other formats.
    pub java_method_signatures: std::collections::HashMap<u64, String>,
    /// Messages produced while loading (DWARF/PDB/LibMatch), for the Output pane.
    pub load_messages: Vec<String>,
    /// DWARF macro constants (value -> name) from `load_messages` and
    /// `.debug_macro`, computed on first decompile. Cached because the
    /// computation rescans both inputs: per function that is
    /// O(functions x messages) on a large binary.
    pub named_constants: std::sync::OnceLock<std::collections::HashMap<i64, String>>,
}

impl Default for Database {
    fn default() -> Self {
        Self::new("untitled", "")
    }
}

impl Database {
    pub fn new(title: &str, arch: &str) -> Self {
        Self {
            title: title.to_string(),
            path: None,
            arch: arch.to_string(),
            entry: 0,
            segments: Vec::new(),
            functions: Vec::new(),
            imports: Vec::new(),
            extra_xrefs: Vec::new(),
            data_symbols: Vec::new(),
            data_types: Vec::new(),
            dispatch_sites: Vec::new(),
            got_names: Vec::new(),
            strings: Vec::new(),
            local_types: Vec::new(),
            enumerators: Vec::new(),
            isa: "x86_64".to_string(),
            format: "raw".to_string(),
            compiler: None,
            assembler: None,
            calling_convention: None,
            elf_abi_flags: None,
            pdb_path: None,
            debug_sections: Vec::new(),
            dwarf_frame: std::collections::HashMap::new(),
            line_info: std::collections::HashMap::new(),
            dwarf_inlined: Vec::new(),
            recovered_prototypes: std::collections::HashMap::new(),
            recovered_signature_meta: std::collections::HashMap::new(),
            java_method_signatures: std::collections::HashMap::new(),
            load_messages: Vec::new(),
            named_constants: std::sync::OnceLock::new(),
        }
    }

    /// Index of the function that contains `addr` (or starts exactly there).
    pub fn function_index_at(&self, addr: u64) -> Option<usize> {
        self.functions
            .iter()
            .position(|f| addr >= f.addr && addr < f.end)
            .or_else(|| self.functions.iter().position(|f| f.addr == addr))
    }

    pub fn function_index_exact(&self, addr: u64) -> Option<usize> {
        self.functions.iter().position(|f| f.addr == addr)
    }

    pub fn function_by_name(&self, name: &str) -> Option<usize> {
        self.functions.iter().position(|f| f.name == name)
    }

    /// Human name for an address: import, function, data symbol, or
    /// `sub_XXXX` / `loc_XXXX`. GOT slot names are not considered here;
    /// the annotator checks `got_names` for RIP-relative operands.
    pub fn name_for_addr(&self, addr: u64) -> Option<String> {
        for imp in &self.imports {
            if imp.addr == Some(addr) {
                return Some(imp.name.clone());
            }
        }
        for f in &self.functions {
            if f.addr == addr {
                return Some(f.name.clone());
            }
        }
        for (data_addr, name) in &self.data_symbols {
            if *data_addr == addr {
                return Some(name.clone());
            }
        }
        None
    }

    pub fn sub_name(addr: u64) -> String {
        format!("sub_{addr:X}")
    }

    pub fn bytes_at(&self, addr: u64, len: usize) -> Vec<u8> {
        for seg in &self.segments {
            if seg.contains(addr) {
                let off = (addr - seg.addr) as usize;
                let end = (off + len).min(seg.data.len());
                return seg.data[off..end].to_vec();
            }
        }
        Vec::new()
    }

    fn segment_at(&self, addr: u64) -> Option<(&Segment, usize)> {
        self.segments.iter().find_map(|seg| {
            seg.addr
                .checked_add(seg.data.len() as u64)
                .filter(|&end| addr >= seg.addr && addr < end)
                .map(|_| (seg, (addr - seg.addr) as usize))
        })
    }

    /// First known string address strictly after `addr`, used to stop C
    /// string reads before they bleed into an adjacent string.
    fn next_string_addr(&self, addr: u64) -> Option<u64> {
        let idx = self.strings.partition_point(|s| s.addr <= addr);
        self.strings.get(idx).map(|s| s.addr).filter(|&a| a > addr)
    }

    /// NUL-terminated string at a virtual address, length-capped. Stops at
    /// the first NUL, non-printable byte, or known adjacent string address so
    /// raw binary bytes do not extend a string across neighbouring data.
    pub fn cstr_at(&self, addr: u64, max: usize) -> Option<String> {
        let (seg, off) = self.segment_at(addr)?;
        let mut limit = (seg.data.len() - off).min(max);
        if let Some(next) = self.next_string_addr(addr) {
            limit = limit.min((next - addr) as usize);
        }
        let slice = &seg.data[off..off + limit];
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < slice.len() {
            let b = slice[i];
            if b == 0 {
                break;
            }
            if is_text_byte(b) {
                out.push(b);
                i += 1;
                continue;
            }
            let Some(w) = utf8_printable_len(&slice[i..]) else {
                break;
            };
            out.extend_from_slice(&slice[i..i + w]);
            i += w;
        }
        let text = String::from_utf8_lossy(&out).into_owned();
        if text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        {
            return None;
        }
        Some(text)
    }

    /// Read a Pascal ShortString, Delphi/FPC AnsiString, UnicodeString or
    /// WideString at `addr`. ShortString `addr` is the length byte; Ansi/
    /// WideString `addr` is the first character, with its header at `addr-8`
    /// or `addr-4`. Only non-executable segments are accepted to avoid
    /// mistaking code bytes for a length prefix.
    pub fn pascal_string_at(&self, addr: u64) -> Option<TypedString> {
        let (seg, off) = self.segment_at(addr)?;
        if seg.executable {
            return None;
        }
        let data = &seg.data;

        // Delphi/FPC AnsiString or UnicodeString: [codepage u32][len u32]
        // followed by `len` characters and a NUL terminator.
        if off >= 8 {
            let hdr = &data[off - 8..off];
            let cp = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if plausible_codepage(cp) && len >= MIN_PASCAL_TEXT_LEN {
                // Codepage 1200 counts UTF-16 code units; other codepages
                // count bytes.
                let byte_len = if cp == 1200 {
                    len.saturating_mul(2)
                } else {
                    len
                };
                if byte_len <= MAX_PASCAL_STRING_BYTES
                    && off + byte_len < data.len()
                    && data[off + byte_len] == 0
                {
                    let chars = &data[off..off + byte_len];
                    let decoded = if cp == 1200 {
                        (off + byte_len + 2 <= data.len()
                            && data[off + byte_len..off + byte_len + 2] == [0, 0])
                        .then(|| decode_utf16le(chars))
                        .flatten()
                    } else {
                        decode_ansi_bytes(chars, cp)
                    };
                    if let Some(text) = decoded {
                        let kind = if cp == 1200 {
                            StringKind::DelphiWide
                        } else {
                            StringKind::DelphiAnsi
                        };
                        return Some(TypedString {
                            text,
                            consumed: byte_len,
                            kind,
                            encoding: Some(cp),
                        });
                    }
                }
            }
        }

        // Delphi/FPC WideString (BSTR layout): [byte_len u32] at addr-4,
        // UTF-16LE characters, trailing 2-byte NUL.
        if off >= 4 {
            let len =
                u32::from_le_bytes([data[off - 4], data[off - 3], data[off - 2], data[off - 1]])
                    as usize;
            if len >= 4
                && len % 2 == 0
                && len <= MAX_PASCAL_STRING_BYTES
                && off + len + 2 <= data.len()
                && data[off + len..off + len + 2] == [0, 0]
                && let Some(text) = decode_utf16le(&data[off..off + len])
            {
                return Some(TypedString {
                    text,
                    consumed: len,
                    kind: StringKind::DelphiWide,
                    encoding: Some(1200),
                });
            }
        }

        // Pascal ShortString: [u8 len][len bytes].
        let len = data[off] as usize;
        if len >= MIN_PASCAL_TEXT_LEN
            && off + 1 + len <= data.len()
            && let Some(text) = decode_ansi_bytes(&data[off + 1..off + 1 + len], 0)
        {
            return Some(TypedString {
                text,
                consumed: 1 + len,
                kind: StringKind::PascalShort,
                encoding: None,
            });
        }
        None
    }

    /// Resolve a string at `addr`: a registered `DataString` first, then a
    /// length-prefixed Pascal/Delphi string, then a bounded C string.
    pub fn typed_string_at(&self, addr: u64) -> Option<TypedString> {
        if let Some(s) = self.string_at(addr) {
            return Some(TypedString {
                consumed: s.text.len() + usize::from(s.kind == StringKind::PascalShort),
                text: s.text.clone(),
                kind: s.kind,
                encoding: s.encoding,
            });
        }
        self.pascal_string_at(addr).or_else(|| {
            self.cstr_at(addr, 256).map(|text| TypedString {
                consumed: text.len() + 1,
                text,
                kind: StringKind::C,
                encoding: None,
            })
        })
    }

    pub fn string_at(&self, addr: u64) -> Option<&DataString> {
        self.strings.iter().find(|s| s.addr == addr)
    }
}

/// Format a signed value the way IDA prints immediates in listing lines.
pub fn fmt_imm(value: i64) -> String {
    match value {
        -9..=9 => value.to_string(),
        v if v > 0 => format!("0x{v:X}"),
        v => format!("-0x{:X}", v.unsigned_abs()),
    }
}

/// Address in the `4011E0` style IDA uses in jump comments.
pub fn fmt_addr(addr: u64) -> String {
    format!("{addr:X}")
}
