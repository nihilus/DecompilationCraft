//! Recover function boundaries and names from a Go binary's
//! `runtime.pclntab` (`pcHeader` + functab + `_func` records +
//! funcnametab), so a stripped Go ELF/PE/Mach-O -- no symbol table,
//! only unnamed `sub_*` functions -- still yields named functions.
//!
//! This module is deliberately pure (std only, no `Database`
//! dependency): a loader/finalize hook feeds it bytes and merges
//! the result. See the registration snippet at the bottom.
//!
//! Format sources (Go toolchain):
//! - `src/runtime/symtab.go` (`release-branch.go1.20`): `pcHeader`
//!   (magic, pad1/pad2, minLC, ptrSize, nfunc, nfiles, textStart,
//!   funcnameOffset, cuOffset, filetabOffset, pctabOffset,
//!   pclnOffset) and `functab { entryoff, funcoff uint32 }`.
//! - `src/runtime/runtime2.go`: the `_func` record
//!   (`entryOff uint32, nameOff int32, args, deferreturn, pcsp,
//!   pcfile, pcln, npcdata, cuOffset` [, `startLine` since 1.20],
//!   `funcID, flag, pad, nfuncdata`).
//! - `src/internal/abi/symtab.go`: the magic constants.
//! - `src/debug/gosym/pclntab.go` (`parsePclnTab`, in both go1.17
//!   and go1.20.14): endianness from the magic, sub-table offsets,
//!   functab sizing `(2*nfunc+1)` fields (the trailing field is
//!   the end PC of the last function), and that pre-1.18 functab
//!   fields and `_func.entry` are pointer-sized absolute values
//!   while 1.18+ functab fields and `_func.entryOff` are `uint32`
//!   offsets (entry relative to `textStart`, funcoff relative to
//!   `pclnOffset`). Also golang.org/s/go12symtab.
//!
//! Magics (read as a native `uint32`; the byte-swapped value
//! selects the opposite endianness, as in `debug/gosym`):
//!
//! | magic         | Go versions | header words after the 8-byte preamble            |
//! |---------------|-------------|-----------------------------------------------------|
//! | `0xFFFFFFFB`  | 1.2 - 1.15  | `nfunc`; functab follows the header immediately,  |
//! |               |             | funcname is indexed from the table start           |
//! | `0xFFFFFFFA`  | 1.16 - 1.17 | `nfunc, nfiles, funcnameOff, cuOff, fileOff,       |
//! |               |             | pctabOff, pclnOff` (no textStart)                  |
//! | `0xFFFFFFF0`  | 1.18 - 1.19 | the 1.16 words plus `textStart` at word 2          |
//! | `0xFFFFFFF1`  | 1.20+       | same header/offsets as 1.18; `_func` gains           |
//! |               |             | `startLine` (we read only entry/nameOff, so the     |
//! |               |             | record-tail difference does not matter here)       |
//!
//! Addresses: `start` is `textStart + entryoff` for 1.18+ (so a
//! header whose `textStart` field is 0/unrelocated, as `gosym`
//! warns can happen, yields text-relative offsets -- callers
//! scanning loaded segments should rebase by the text segment's
//! address in that case) and the absolute functab PC before
//! 1.18. `end` is the next functab entry's PC (the trailing
//! `(nfunc+1)`-th entry for the last function).

/// One function recovered from a pclntab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoFunc {
    pub name: String,
    /// Entry address (VA, or text-relative offset if the header's
    /// `textStart` is 0; see the module docs).
    pub start: u64,
    /// End address: the next function's entry, or the functab's
    /// trailing entry for the last function.
    pub end: u64,
}

/// Hard caps, so a stray magic sequence inside a large image
/// cannot drive unbounded allocation: every count is also
/// bounded by the functab fitting inside the supplied bytes.
const MAX_NFUNC: u64 = 1_000_000;
const MAX_NFILES: u64 = 1_000_000;
const MAX_NAME_LEN: usize = 16 * 1024;

const MAGIC_GO12: u32 = 0xFFFF_FFFB; // Go 1.2 - 1.15
const MAGIC_GO116: u32 = 0xFFFF_FFFA; // Go 1.16 - 1.17
const MAGIC_GO118: u32 = 0xFFFF_FFF0; // Go 1.18 - 1.19
const MAGIC_GO120: u32 = 0xFFFF_FFF1; // Go 1.20+

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    Go12,
    Go116,
    Go118,
    Go120,
}

impl Version {
    fn from_magic(magic: u32) -> Option<Self> {
        match magic {
            MAGIC_GO12 => Some(Version::Go12),
            MAGIC_GO116 => Some(Version::Go116),
            MAGIC_GO118 => Some(Version::Go118),
            MAGIC_GO120 => Some(Version::Go120),
            _ => None,
        }
    }

    /// 1.18+: functab fields are `uint32` offsets and the header
    /// carries `textStart`.
    fn relative(self) -> bool {
        matches!(self, Version::Go118 | Version::Go120)
    }
}

struct Header {
    version: Version,
    big_endian: bool,
    min_lc: u64,
    ptr_size: usize,
    nfunc: u64,
    text_start: u64,
    /// Base of the funcnametab (0 for Go12, where names are
    /// indexed from the start of the whole table).
    funcname_base: u64,
    /// Base that `_func` funcoffs are relative to (the functab
    /// itself for 1.16+, the table start for Go12).
    func_base: u64,
    functab_off: u64,
}

fn u32_at(bytes: &[u8], off: usize, big_endian: bool) -> Result<u32, String> {
    let b = bytes
        .get(off..off + 4)
        .ok_or_else(|| format!("truncated pclntab: u32 at offset {off:#x}"))?;
    let a = [b[0], b[1], b[2], b[3]];
    Ok(if big_endian {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    })
}

fn word_at(bytes: &[u8], off: usize, ptr_size: usize, big_endian: bool) -> Result<u64, String> {
    if ptr_size == 4 {
        return Ok(u32_at(bytes, off, big_endian)? as u64);
    }
    let b = bytes
        .get(off..off + 8)
        .ok_or_else(|| format!("truncated pclntab: word at offset {off:#x}"))?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Ok(if big_endian {
        u64::from_be_bytes(a)
    } else {
        u64::from_le_bytes(a)
    })
}

fn i32_at(bytes: &[u8], off: usize, big_endian: bool) -> Result<i32, String> {
    Ok(u32_at(bytes, off, big_endian)? as i32)
}

fn parse_header(bytes: &[u8]) -> Result<Header, String> {
    if bytes.len() < 8 {
        return Err(format!(
            "truncated pclntab: {} bytes, need at least a pcHeader preamble",
            bytes.len()
        ));
    }
    let le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (magic, big_endian) = match (Version::from_magic(le), Version::from_magic(be)) {
        (Some(_), _) => (le, false),
        (_, Some(_)) => (be, true),
        _ => return Err(format!("bad pclntab magic {le:#010x}")),
    };
    let version = Version::from_magic(magic).expect("magic checked above");
    if bytes[4] != 0 || bytes[5] != 0 {
        return Err(format!(
            "bad pclntab padding bytes {:#x} {:#x}",
            bytes[4], bytes[5]
        ));
    }
    let min_lc = bytes[6] as u64;
    if !matches!(bytes[6], 1 | 2 | 4) {
        return Err(format!("bad pclntab minLC {}", bytes[6]));
    }
    let ptr_size = match bytes[7] {
        4 => 4usize,
        8 => 8usize,
        other => return Err(format!("bad pclntab ptrSize {other}")),
    };
    let header_size = 8 + match version {
        Version::Go12 => ptr_size as u64,
        Version::Go116 => 7 * ptr_size as u64,
        Version::Go118 | Version::Go120 => 8 * ptr_size as u64,
    };
    if bytes.len() < header_size as usize {
        return Err(format!(
            "truncated pclntab pcHeader: {} bytes, header is {header_size}",
            bytes.len()
        ));
    }
    let word = |i: u64| -> Result<u64, String> {
        word_at(bytes, 8 + (i as usize) * ptr_size, ptr_size, big_endian)
    };
    let nfunc = word(0)?;
    if nfunc > MAX_NFUNC {
        return Err(format!("implausible pclntab nfunc {nfunc}"));
    }
    // Sub-table offsets must lie after the header and inside the
    // supplied bytes (for a slice starting at the pcHeader).
    let check_off = |name: &str, off: u64| -> Result<(), String> {
        if off < header_size {
            return Err(format!("pclntab {name}Offset {off:#x} inside pcHeader"));
        }
        if off > bytes.len() as u64 {
            return Err(format!(
                "pclntab {name}Offset {off:#x} past end ({} bytes)",
                bytes.len()
            ));
        }
        Ok(())
    };
    let (nfiles, text_start, funcname_base, func_base, functab_off) = match version {
        Version::Go12 => (0, 0, 0, 0, header_size),
        Version::Go116 => (word(1)?, 0, word(2)?, word(6)?, word(6)?),
        Version::Go118 | Version::Go120 => (word(1)?, word(2)?, word(3)?, word(7)?, word(7)?),
    };
    if nfiles > MAX_NFILES {
        return Err(format!("implausible pclntab nfiles {nfiles}"));
    }
    if !matches!(version, Version::Go12) {
        check_off("funcname", funcname_base)?;
        check_off("pcln", func_base)?;
        // cu/file/pctab offsets (words 3..6, resp. 4..7): not
        // needed for names/addresses, but a table whose offsets
        // run off the end is not a pcHeader.
        let pctab_word = if version.relative() { 6 } else { 5 };
        for w in (if version.relative() { 4 } else { 3 })..=pctab_word {
            check_off("sub-table", word(w)?)?;
        }
        if nfunc > 0 && (funcname_base as usize >= bytes.len() || func_base as usize >= bytes.len())
        {
            return Err("truncated pclntab: sub-table offset at end of buffer".to_string());
        }
    }
    Ok(Header {
        version,
        big_endian,
        min_lc,
        ptr_size,
        nfunc,
        text_start,
        funcname_base,
        func_base,
        functab_off,
    })
}

/// Read the NUL-terminated function name at `pos`.
fn read_name(bytes: &[u8], pos: usize) -> Result<String, String> {
    let slice = bytes
        .get(pos..)
        .ok_or_else(|| format!("pclntab name offset {pos:#x} past end"))?;
    let limit = slice.len().min(MAX_NAME_LEN);
    let end = slice[..limit]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| format!("unterminated/overlong pclntab name at {pos:#x}"))?;
    if end == 0 {
        return Err(format!("empty pclntab name at {pos:#x}"));
    }
    std::str::from_utf8(&slice[..end])
        .map(|s| s.to_string())
        .map_err(|e| format!("non-UTF-8 pclntab name at {pos:#x}: {e}"))
}

/// Parse a pclntab starting at `bytes[0]` (typically exactly the
/// `.gopclntab` section, or a slice of an image starting at the
/// pcHeader). Supports Go 1.2-1.15, 1.16-1.17, 1.18-1.19 and
/// 1.20+ headers, both endiannesses.
pub fn parse_pclntab(bytes: &[u8]) -> Result<Vec<GoFunc>, String> {
    let hdr = parse_header(bytes)?;
    parse_with_header(bytes, &hdr)
}

fn parse_with_header(bytes: &[u8], hdr: &Header) -> Result<Vec<GoFunc>, String> {
    let field_size = if hdr.version.relative() {
        4usize
    } else {
        hdr.ptr_size
    };
    // (2*nfunc+1) fields: nfunc (pc, funcoff) pairs plus the
    // trailing PC that ends the last function (debug/gosym).
    let functab_bytes = (2 * hdr.nfunc + 1)
        .checked_mul(field_size as u64)
        .ok_or("pclntab functab size overflow")?;
    let functab_end = hdr
        .functab_off
        .checked_add(functab_bytes)
        .ok_or("pclntab functab offset overflow")?;
    if functab_end > bytes.len() as u64 {
        return Err(format!(
            "truncated pclntab functab: {nfunc} functions need {functab_bytes} bytes at {:#x}, buffer is {} bytes",
            hdr.functab_off,
            bytes.len(),
            nfunc = hdr.nfunc,
        ));
    }
    if hdr.nfunc == 0 {
        return Ok(Vec::new());
    }
    let field = |bytes: &[u8], idx: u64| -> Result<u64, String> {
        let off = (hdr.functab_off + idx * field_size as u64) as usize;
        if hdr.version.relative() {
            Ok(u32_at(bytes, off, hdr.big_endian)? as u64)
        } else {
            word_at(bytes, off, hdr.ptr_size, hdr.big_endian)
        }
    };
    // Raw functab PCs (offsets for 1.18+, absolute before) and
    // their resolved addresses, nfunc+1 of them.
    let mut raw_pcs = Vec::with_capacity(hdr.nfunc as usize + 1);
    let mut pcs = Vec::with_capacity(hdr.nfunc as usize + 1);
    for i in 0..=hdr.nfunc {
        let raw = field(bytes, 2 * i)?;
        if !hdr.version.relative() && raw == 0 {
            return Err(format!("pclntab functab entry {i} has PC 0"));
        }
        let pc = if hdr.version.relative() {
            raw.checked_add(hdr.text_start)
                .ok_or("pclntab entry PC overflow")?
        } else {
            raw
        };
        if pc % hdr.min_lc != 0 {
            return Err(format!(
                "pclntab functab entry {i} PC {pc:#x} not aligned to minLC {}",
                hdr.min_lc
            ));
        }
        if let Some(&prev) = pcs.last() {
            if pc <= prev {
                return Err(format!(
                    "pclntab functab not strictly increasing at entry {i} ({pc:#x} after {prev:#x})"
                ));
            }
        }
        raw_pcs.push(raw);
        pcs.push(pc);
    }
    // `_func` fixed prefix we need: entry(+entryOff) then nameOff.
    let func_prefix = if hdr.version.relative() {
        8
    } else {
        hdr.ptr_size + 4
    };
    let mut funcs = Vec::with_capacity(hdr.nfunc as usize);
    for i in 0..hdr.nfunc {
        let funcoff = field(bytes, 2 * i + 1)?;
        let func_pos = (hdr.func_base + funcoff) as usize;
        if func_pos
            .checked_add(func_prefix)
            .map_or(true, |end| end > bytes.len())
        {
            return Err(format!(
                "truncated pclntab _func {i} at {func_pos:#x} (funcoff {funcoff:#x})"
            ));
        }
        // Cross-check `_func.entryOff`/`.entry` against the
        // functab PC: they are the same value by definition
        // (runtime2.go), so a mismatch means a false positive.
        let func_entry = if hdr.version.relative() {
            u32_at(bytes, func_pos, hdr.big_endian)? as u64
        } else {
            word_at(bytes, func_pos, hdr.ptr_size, hdr.big_endian)?
        };
        if func_entry != raw_pcs[i as usize] {
            return Err(format!(
                "pclntab _func {i} entry {func_entry:#x} != functab PC {:#x}",
                raw_pcs[i as usize]
            ));
        }
        let name_off_pos = func_pos
            + if hdr.version.relative() {
                4
            } else {
                hdr.ptr_size
            };
        let name_off = i32_at(bytes, name_off_pos, hdr.big_endian)?;
        if name_off < 0 {
            return Err(format!("pclntab _func {i} has negative nameOff {name_off}"));
        }
        let name_pos = (hdr.funcname_base + name_off as u64) as usize;
        let name = read_name(bytes, name_pos).map_err(|e| format!("pclntab _func {i}: {e}"))?;
        funcs.push(GoFunc {
            name,
            start: pcs[i as usize],
            end: pcs[i as usize + 1],
        });
    }
    Ok(funcs)
}

fn magic_at(bytes: &[u8], off: usize) -> bool {
    // Little-endian magics: FB/FA/F0/F1 FF FF FF; big-endian:
    // FF FF FF FB/FA/F0/F1 (debug/gosym tries both readings).
    let is_magic_byte = |b: u8| matches!(b, 0xFB | 0xFA | 0xF0 | 0xF1);
    (bytes[off + 1] == 0xFF
        && bytes[off + 2] == 0xFF
        && bytes[off + 3] == 0xFF
        && is_magic_byte(bytes[off]))
        || (bytes[off] == 0xFF
            && bytes[off + 1] == 0xFF
            && bytes[off + 2] == 0xFF
            && is_magic_byte(bytes[off + 3]))
}

/// Scan a whole image (file bytes, or one loaded segment's data)
/// for a pcHeader at 16-byte alignment and parse it. Candidates
/// must pass [`parse_pclntab`]'s full sanity checks, have a
/// non-zero function count, and a `ptrSize` matching `is64`;
/// the first candidate that parses wins. Returns the pcHeader's
/// offset within `bytes` and its functions (`start` values are
/// as [`parse_pclntab`] reports them; note the `textStart == 0`
/// rebasing caveat in the module docs).
pub fn find_pclntab_offset(bytes: &[u8], is64: bool) -> Option<(usize, Vec<GoFunc>)> {
    let want_ptr_size: u8 = if is64 { 8 } else { 4 };
    let mut off = 0usize;
    while off + 16 <= bytes.len() {
        if magic_at(bytes, off) && bytes[off + 7] == want_ptr_size {
            if let Ok(funcs) = parse_pclntab(&bytes[off..]) {
                if !funcs.is_empty() {
                    return Some((off, funcs));
                }
            }
        }
        off += 16;
    }
    None
}

/// [`find_pclntab_offset`] without the offset; `Err` if no
/// pcHeader parses anywhere in `bytes`.
pub fn find_pclntab(bytes: &[u8], is64: bool) -> Result<Vec<GoFunc>, String> {
    find_pclntab_offset(bytes, is64)
        .map(|(_, funcs)| funcs)
        .ok_or_else(|| {
            format!(
                "no Go pclntab pcHeader found at 16-byte alignment ({} bytes, {})",
                bytes.len(),
                if is64 { "64-bit" } else { "32-bit" }
            )
        })
}

/// Whether `tok` (a maximal `[0-9a-z.]` run starting with `go1.`)
/// is a Go toolchain version: `go1.<minor>[.<patch>][<rc-ish><n>]`,
/// e.g. `go1.21`, `go1.22.5`, `go1.21rc3`.
fn go_version_token_ok(tok: &[u8]) -> bool {
    fn digits(tok: &[u8], pos: &mut usize) -> bool {
        let start = *pos;
        while *pos < tok.len() && tok[*pos].is_ascii_digit() {
            *pos += 1;
        }
        *pos > start
    }
    let mut pos = 4; // "go1."
    if !digits(tok, &mut pos) {
        return false;
    }
    if pos < tok.len() && tok[pos] == b'.' {
        pos += 1;
        if !digits(tok, &mut pos) {
            return false;
        }
    }
    if pos < tok.len() {
        if !tok[pos].is_ascii_lowercase() {
            return false;
        }
        while pos < tok.len() && tok[pos].is_ascii_lowercase() {
            pos += 1;
        }
        if !digits(tok, &mut pos) {
            return false;
        }
    }
    pos == tok.len()
}

/// Conservative Go toolchain version (`runtime.buildVersion`,
/// e.g. `"go1.22.5"`) by scanning `seg[after..]` for the first
/// bounded `go1.<minor>[.<patch>][<pre><n>]` token: the byte
/// before it must not be `[0-9A-Za-z._]` and the byte after the
/// maximal `[0-9a-z.]` run must be end-of-segment, `0`, `< 0x20`,
/// or a quote. The exact `moduledata.buildVersion` pointer
/// chase is deliberately skipped: `moduledata` is not reachable
/// from the pcHeader alone and its `buildVersion` field offset
/// varies by Go version and pointer size; this anchored scan is
/// the honest subset (it can miss a version packed directly
/// between other Go strings, which are not NUL-terminated).
pub fn detect_go_version_after(seg: &[u8], after: usize) -> Option<String> {
    let mut i = after;
    while i + 4 <= seg.len() {
        let prev_ok = i == 0
            || !(seg[i - 1].is_ascii_alphanumeric() || seg[i - 1] == b'.' || seg[i - 1] == b'_');
        if prev_ok && seg[i..].starts_with(b"go1.") {
            let mut end = i + 4;
            while end < seg.len()
                && (seg[end].is_ascii_lowercase() || seg[end].is_ascii_digit() || seg[end] == b'.')
            {
                end += 1;
            }
            let followed = end >= seg.len()
                || seg[end] == 0
                || seg[end] < 0x20
                || matches!(seg[end], b'"' | b'\'');
            if followed && go_version_token_ok(&seg[i..end]) {
                return std::str::from_utf8(&seg[i..end]).ok().map(str::to_string);
            }
            i = end;
            continue;
        }
        i += 1;
    }
    None
}

/// [`detect_go_version_after`] over the whole segment, but only
/// when a pcHeader parses in `seg` (see [`find_pclntab_offset`]);
/// `None` when the segment holds no validated pclntab at all.
/// The scan starts at 0, not at the pcHeader: in a real Go ELF
/// the `runtime.buildVersion` string sits in `.rodata` *before*
/// `.gopclntab` in the same PT_LOAD (measured go1.22.5 arm64:
/// token at segment+0x3b778, pcHeader at segment+0x3de80), so
/// anchoring the scan at the pcHeader misses it. The validated
/// pcHeader is still required, so unrelated data in an image
/// with no pclntab cannot match.
pub fn detect_go_version(seg: &[u8], is64: bool) -> Option<String> {
    find_pclntab_offset(seg, is64)?;
    detect_go_version_after(seg, 0)
}

// ---------------------------------------------------------------------------
// Registration / finalize-hook snippet (NOT wired up here; apply
// in src/formats/mod.rs when integrating):
//
//     pub mod go_pclntab;
//
// then, at the very top of `finalize()` -- before `discover()` and
// `crate::symbols::apply(db)`, the two passes that would otherwise
// mint `sub_*` names -- merge pclntab functions when the loader
// found no real symbols. pclntab is not a standalone loader (it
// needs the host image's segments), so it does not belong in
// `loaders()`:
//
//     if db.functions.iter().all(|f| f.name.starts_with("sub_")) {
//         let is64 = matches!(
//             db.isa.as_str(),
//             "x86_64" | "aarch64" | "ppc64" | "ppc64le" | "mips64"
//                 | "mips64le" | "s390x" | "riscv64" | "loong64"
//         );
//         'image: for seg in &db.segments {
//             let Some((off, funcs)) =
//                 go_pclntab::find_pclntab_offset(&seg.data, is64)
//             else {
//                 continue;
//             };
//             let mut added = 0usize;
//             for gf in funcs {
//                 // If the header's textStart was 0 (unrelocated),
//                 // gf.start/gf.end are text-relative offsets:
//                 // add the executable segment's addr first.
//                 if let Some(f) =
//                     db.functions.iter_mut().find(|f| f.addr == gf.start)
//                 {
//                     if f.name.starts_with("sub_") {
//                         f.name = gf.name.clone();
//                         f.end = gf.end;
//                     }
//                 } else {
//                     // Sweep [gf.start, gf.end) for instructions
//                     // here (as `discover()` does) before pushing.
//                     db.functions.push(Function {
//                         addr: gf.start,
//                         end: gf.end,
//                         name: gf.name,
//                         instructions: Vec::new(),
//                         pseudo: Vec::new(),
//                         prototype: String::new(),
//                         debug_locals: Vec::new(),
//                         library: None,
//                     });
//                 }
//                 added += 1;
//             }
//             if added > 0 {
//                 db.load_messages.push(format!(
//                     "[gopclntab] recovered {added} functions \
//                      (pcHeader at +{off:#x} in {})",
//                     seg.name
//                 ));
//                 break 'image; // one Go module per binary
//             }
//         }
//         db.functions.sort_by_key(|f| f.addr);
//     }
//
// ---------------------------------------------------------------------------
