//! Structured exception handling / unwind metadata: DWARF
//! `.eh_frame` + `.eh_frame_hdr` (ELF/Mach-O) and PE `.pdata`
//! (`RUNTIME_FUNCTION` triplets) with `UNWIND_INFO` headers.
//!
//! Layouts and sources:
//!
//! * `.eh_frame_hdr` (LSB Core, "`.eh_frame_hdr` Section Format"):
//!   `version:u8` (=1), `eh_frame_ptr_enc:u8`, `fde_count_enc:u8`,
//!   `table_enc:u8`, then `eh_frame_ptr` and `fde_count` encoded per
//!   their encoding bytes, then `fde_count` sorted pairs
//!   `(initial_location, fde_ptr)`, both encoded with `table_enc`.
//!   `DW_EH_PE_omit` for `fde_count_enc`/`table_enc` means no table.
//! * `DW_EH_PE_*` encoding bytes (LLVM `BinaryFormat/Dwarf.h`):
//!   format in the low nibble (`absptr` 0x00, `uleb128` 0x01,
//!   `udata2` 0x02, `udata4` 0x03, `udata8` 0x04, `sleb128` 0x09,
//!   `sdata2` 0x0a, `sdata4` 0x0b, `sdata8` 0x0c), application in the
//!   next nibble (`pcrel` 0x10, `textrel` 0x20, `datarel` 0x30,
//!   `funcrel` 0x40, `aligned` 0x50), `indirect` 0x80, `omit` 0xff.
//!   So the common GCC x86-64 forms are `0x1b` = sdata4|pcrel and
//!   `0x03`/`0x04` = abs udata4/udata8 (not 0x0b/0x0c).
//! * CIE/FDE records (DWARF 5 section 6.4, LLVM
//!   `DWARFDebugFrame.cpp`): `length:u32` (0xffffffff escapes to a
//!   u64 length), `CIE_id` (0 = CIE in `.eh_frame`; in an FDE it is
//!   the offset back to its CIE), then for a CIE: version,
//!   augmentation C-string, code-align ULEB128, data-align SLEB128,
//!   return-register (u8 in version 1, ULEB128 later), and when the
//!   augmentation contains `z`, a ULEB128 augmentation-data length
//!   followed by fields in augmentation-string order: `P` =
//!   personality encoding byte + encoded pointer, `L` = LSDA
//!   encoding byte, `R` = FDE pointer encoding byte (`B`/`S`/`G`
//!   carry no data). An FDE holds `initial_location` (encoded per
//!   `R`, default absptr = address size), `address_range` (a length:
//!   only the format nibble of `R` applies, never pcrel), and
//!   augmentation data (a ULEB128 length, then the LSDA pointer per
//!   `L` when present) when its CIE augmentation contains `z`.
//! * PE x64/ARM64 (Microsoft Learn, "x64 exception handling"):
//!   `.pdata` is a sorted array of 12-byte `RUNTIME_FUNCTION`
//!   `{BeginAddress:u32-RVA, EndAddress:u32-RVA,
//!   UnwindInfoAddress:u32-RVA}`. `UNWIND_INFO` starts with
//!   version (low 3 bits) and flags (high 5 bits: 1=EHANDLER,
//!   2=UHANDLER, 4=CHAININFO), then `SizeOfProlog`, `CountOfCodes`,
//!   frame-register (low nibble) / scaled frame-offset (high
//!   nibble), padded unwind-code slots, then the handler RVA or a
//!   chained `RUNTIME_FUNCTION`.
//!
//! All parsers are bounds-checked and little-endian (the PE targets
//! and most ELF targets here): unknown/reserved encodings and
//! truncated input yield an empty vec / `None`, never a panic.
//! PC-relative decoding needs the loaded address of the section:
//! the plain `parse_*` functions assume the slice starts at address
//! 0 (so pcrel resolves against the offset in the slice), while the
//! `*_at` variants take the section's base address. `apply` uses
//! the `_at` forms for named segments; `Database::debug_sections`
//! carry no address, so pcrel data from there only resolves when it
//! was encoded against 0. `textrel`/`datarel`/`funcrel` have no
//! base available in a bare slice and decode as the raw value;
//! `indirect` likewise (there is no memory to dereference).

use crate::model::Database;
use std::collections::{HashMap, HashSet};

/// DW_EH_PE format nibble: address-size unsigned (4 or 8 bytes).
pub const DW_EH_PE_ABSPTR: u8 = 0x00;
/// DW_EH_PE format: unsigned LEB128.
pub const DW_EH_PE_ULEB128: u8 = 0x01;
/// DW_EH_PE format: unsigned 2-byte.
pub const DW_EH_PE_UDATA2: u8 = 0x02;
/// DW_EH_PE format: unsigned 4-byte.
pub const DW_EH_PE_UDATA4: u8 = 0x03;
/// DW_EH_PE format: unsigned 8-byte.
pub const DW_EH_PE_UDATA8: u8 = 0x04;
/// DW_EH_PE format: signed LEB128.
pub const DW_EH_PE_SLEB128: u8 = 0x09;
/// DW_EH_PE format: signed 2-byte.
pub const DW_EH_PE_SDATA2: u8 = 0x0a;
/// DW_EH_PE format: signed 4-byte.
pub const DW_EH_PE_SDATA4: u8 = 0x0b;
/// DW_EH_PE format: signed 8-byte.
pub const DW_EH_PE_SDATA8: u8 = 0x0c;
/// DW_EH_PE application: value relative to the field's own address.
pub const DW_EH_PE_PCREL: u8 = 0x10;
/// DW_EH_PE application: value relative to the text base.
pub const DW_EH_PE_TEXTREL: u8 = 0x20;
/// DW_EH_PE application: value relative to the data base.
pub const DW_EH_PE_DATAREL: u8 = 0x30;
/// DW_EH_PE application: value relative to the function start.
pub const DW_EH_PE_FUNCREL: u8 = 0x40;
/// DW_EH_PE application: value aligned to the address size.
pub const DW_EH_PE_ALIGNED: u8 = 0x50;
/// DW_EH_PE application bit: value is a pointer to the pointer.
pub const DW_EH_PE_INDIRECT: u8 = 0x80;
/// DW_EH_PE: no value is present.
pub const DW_EH_PE_OMIT: u8 = 0xff;

/// `UNWIND_INFO` flags field: an exception-handler RVA follows the codes.
pub const UNW_FLAG_EHANDLER: u8 = 0x01;
/// `UNWIND_INFO` flags field: a termination-handler RVA follows.
pub const UNW_FLAG_UHANDLER: u8 = 0x02;
/// `UNWIND_INFO` flags field: a chained `RUNTIME_FUNCTION` follows.
pub const UNW_FLAG_CHAININFO: u8 = 0x04;

/// One `.eh_frame` FDE reduced to the function range it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdeInfo {
    /// `initial_location`: first byte of the covered range.
    pub start: u64,
    /// `start + address_range`: one past the last covered byte.
    pub end: u64,
    /// Personality routine pointer from the CIE augmentation, if any.
    pub personality: Option<u64>,
    /// LSDA pointer from the FDE augmentation data, if any.
    pub lsda: Option<u64>,
    /// Loaded address of the FDE record itself (slice offset + base).
    pub fde_addr: u64,
}

/// The parts of a CIE that FDE decoding depends on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CieInfo {
    /// CIE version (1 or 3 in `.eh_frame`, 4 in `.debug_frame`).
    pub version: u8,
    /// Augmentation string, e.g. `"zR"` or `"zPLR"`.
    pub augmentation: String,
    /// Address size used by this CIE's encodings (4 or 8).
    pub addr_size: usize,
    /// Personality routine pointer (`P`), when the CIE carries one.
    pub personality: Option<u64>,
    /// Encoding byte of the personality pointer (`DW_EH_PE_OMIT` if none).
    pub personality_enc: u8,
    /// Encoding byte of the per-FDE LSDA pointer (`L`).
    pub lsda_enc: u8,
    /// Encoding byte of FDE `initial_location`/`address_range` (`R`).
    pub fde_enc: u8,
    /// Whether the augmentation contains `z` (FDEs then carry an
    /// augmentation-data length before their LSDA pointer).
    pub has_augmentation_data: bool,
}

fn norm_addr_size(addr_size: usize) -> usize {
    if addr_size == 4 { 4 } else { 8 }
}

fn rd_u32_le(bytes: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(pos..pos + 4)?.try_into().ok()?,
    ))
}

fn rd_u64_le(bytes: &[u8], pos: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(pos..pos + 8)?.try_into().ok()?,
    ))
}

fn read_uint(bytes: &[u8], pos: &mut usize, size: usize) -> Option<u64> {
    if size == 0 || size > 8 {
        return None;
    }
    let slice = bytes.get(*pos..*pos + size)?;
    let mut value = 0u64;
    for &b in slice.iter().rev() {
        value = (value << 8) | u64::from(b);
    }
    *pos += size;
    Some(value)
}

fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            result |= (u64::from(byte & 0x7f)) << shift;
        }
        shift += 7;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        if shift >= 70 {
            return None;
        }
    }
}

fn read_sleb128(bytes: &[u8], pos: &mut usize) -> Option<i64> {
    let mut result = 0i64;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            result |= i64::from(byte & 0x7f) << shift;
        }
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            return Some(result);
        }
        if shift >= 70 {
            return None;
        }
    }
}

fn read_cstr(bytes: &[u8], pos: &mut usize, end: usize) -> Option<String> {
    let slice = bytes.get(*pos..end)?;
    let nul = slice.iter().position(|&b| b == 0)?;
    let text = String::from_utf8_lossy(&slice[..nul]).into_owned();
    *pos += nul + 1;
    Some(text)
}

/// Decode one DW_EH_PE-encoded value at `*pos` from `bytes`.
/// `pc` is the loaded address of the field itself (for `pcrel`);
/// `addr_size` is only consulted for the `absptr` format.
/// Returns `None` for `omit`, reserved formats, and truncation.
fn decode_encoded(
    bytes: &[u8],
    pos: &mut usize,
    enc: u8,
    pc: u64,
    addr_size: usize,
) -> Option<u64> {
    if enc == DW_EH_PE_OMIT {
        return None;
    }
    let format = enc & 0x0f;
    let application = enc & 0x70;
    if application == DW_EH_PE_ALIGNED {
        let rem = *pos % addr_size.max(1);
        if rem != 0 {
            *pos += addr_size - rem;
        }
    }
    let value: i128 = match format {
        DW_EH_PE_ABSPTR => read_uint(bytes, pos, addr_size)? as i128,
        DW_EH_PE_ULEB128 => read_uleb128(bytes, pos)? as i128,
        DW_EH_PE_UDATA2 => read_uint(bytes, pos, 2)? as i128,
        DW_EH_PE_UDATA4 => read_uint(bytes, pos, 4)? as i128,
        DW_EH_PE_UDATA8 => read_uint(bytes, pos, 8)? as i128,
        DW_EH_PE_SLEB128 => read_sleb128(bytes, pos)? as i128,
        DW_EH_PE_SDATA2 => read_uint(bytes, pos, 2)? as u16 as i16 as i128,
        DW_EH_PE_SDATA4 => read_uint(bytes, pos, 4)? as u32 as i32 as i128,
        DW_EH_PE_SDATA8 => read_uint(bytes, pos, 8)? as i64 as i128,
        _ => return None,
    };
    match application {
        DW_EH_PE_PCREL => Some(pc.wrapping_add(value as u64)),
        // Absolute, and textrel/datarel/funcrel (no base in a bare
        // slice) and aligned all yield the raw decoded value.
        _ => Some(value as u64),
    }
}

/// Parse a `.eh_frame_hdr` header and its binary-search table.
/// Returns `(initial_location, fde_ptr)` pairs. The section is
/// assumed to start at address 0 for pcrel encodings; use
/// [`parse_eh_frame_hdr_at`] with the section's loaded address for
/// real images. Unknown encodings yield an empty vec.
pub fn parse_eh_frame_hdr(bytes: &[u8]) -> Vec<(u64, u64)> {
    parse_eh_frame_hdr_at(bytes, 0)
}

/// [`parse_eh_frame_hdr`] with `base` = loaded address of `bytes[0]`.
/// The `absptr` format (rare here) is read as 8 bytes.
pub fn parse_eh_frame_hdr_at(bytes: &[u8], base: u64) -> Vec<(u64, u64)> {
    if bytes.len() < 4 || bytes[0] != 1 {
        return Vec::new();
    }
    let eh_frame_ptr_enc = bytes[1];
    let fde_count_enc = bytes[2];
    let table_enc = bytes[3];
    let mut pos = 4usize;
    if eh_frame_ptr_enc != DW_EH_PE_OMIT {
        let pc = base.wrapping_add(pos as u64);
        if decode_encoded(bytes, &mut pos, eh_frame_ptr_enc, pc, 8).is_none() {
            return Vec::new();
        }
    }
    if fde_count_enc == DW_EH_PE_OMIT || table_enc == DW_EH_PE_OMIT {
        return Vec::new();
    }
    let pc = base.wrapping_add(pos as u64);
    let Some(count) = decode_encoded(bytes, &mut pos, fde_count_enc, pc, 8) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for _ in 0..count {
        let pc = base.wrapping_add(pos as u64);
        let Some(initial_location) = decode_encoded(bytes, &mut pos, table_enc, pc, 8) else {
            break;
        };
        let pc = base.wrapping_add(pos as u64);
        let Some(fde_ptr) = decode_encoded(bytes, &mut pos, table_enc, pc, 8) else {
            break;
        };
        out.push((initial_location, fde_ptr));
    }
    out
}

/// One CIE/FDE record header inside an `.eh_frame` slice.
#[derive(Clone, Copy)]
struct Record {
    start: usize,
    total: usize,
    len_field_size: usize,
    cie_id_size: usize,
    cie_id: u64,
}

fn records(bytes: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        let Some(len32) = rd_u32_le(bytes, pos) else {
            break;
        };
        if len32 == 0 {
            break;
        }
        if len32 == 0xffff_ffff {
            // DWARF64: 8-byte length and 8-byte CIE_id follow.
            let Some(len64) = rd_u64_le(bytes, pos + 4) else {
                break;
            };
            let Some(total) = len64.checked_add(12).and_then(|t| usize::try_from(t).ok()) else {
                break;
            };
            if total == 0 || pos.checked_add(total).is_none_or(|e| e > bytes.len()) {
                break;
            }
            out.push(Record {
                start: pos,
                total,
                len_field_size: 12,
                cie_id_size: 8,
                cie_id: rd_u64_le(bytes, pos + 12).unwrap_or(u64::MAX),
            });
            pos += total;
        } else {
            let total = 4 + len32 as usize;
            if pos + total > bytes.len() {
                break;
            }
            out.push(Record {
                start: pos,
                total,
                len_field_size: 4,
                cie_id_size: 4,
                cie_id: u64::from(rd_u32_le(bytes, pos + 4).unwrap_or(u32::MAX)),
            });
            pos += total;
        }
    }
    out
}

fn parse_cie_record(bytes: &[u8], rec: &Record, addr_size: usize, base: u64) -> Option<CieInfo> {
    let end = rec.start + rec.total;
    let mut pos = rec.start + rec.len_field_size + rec.cie_id_size;
    let version = *bytes.get(pos)?;
    pos += 1;
    if !matches!(version, 1 | 3 | 4) {
        return None;
    }
    let augmentation = read_cstr(bytes, &mut pos, end)?;
    let mut cie_addr_size = norm_addr_size(addr_size);
    if version == 4 {
        // .debug_frame v4: address size and segment selector size.
        let size = *bytes.get(pos)? as usize;
        pos += 1;
        pos += 1;
        if size == 4 || size == 8 {
            cie_addr_size = size;
        }
    }
    read_uleb128(bytes, &mut pos)?; // code alignment factor
    read_sleb128(bytes, &mut pos)?; // data alignment factor
    if version == 1 {
        let _ = *bytes.get(pos)?;
        pos += 1;
    } else {
        read_uleb128(bytes, &mut pos)?; // return address register
    }
    let mut info = CieInfo {
        version,
        augmentation: augmentation.clone(),
        addr_size: cie_addr_size,
        personality: None,
        personality_enc: DW_EH_PE_OMIT,
        lsda_enc: DW_EH_PE_OMIT,
        fde_enc: DW_EH_PE_ABSPTR,
        has_augmentation_data: augmentation.contains('z'),
    };
    if info.has_augmentation_data {
        for ch in augmentation.bytes() {
            match ch {
                b'z' => {
                    // Augmentation-data length; fields follow it.
                    let aug_len = read_uleb128(bytes, &mut pos)?;
                    if pos.checked_add(aug_len as usize).is_none_or(|e| e > end) {
                        return None;
                    }
                }
                b'P' => {
                    info.personality_enc = *bytes.get(pos)?;
                    pos += 1;
                    if info.personality_enc != DW_EH_PE_OMIT {
                        let pc = base.wrapping_add(pos as u64);
                        info.personality = decode_encoded(
                            bytes,
                            &mut pos,
                            info.personality_enc,
                            pc,
                            cie_addr_size,
                        );
                    }
                }
                b'L' => {
                    info.lsda_enc = *bytes.get(pos)?;
                    pos += 1;
                }
                b'R' => {
                    info.fde_enc = *bytes.get(pos)?;
                    pos += 1;
                }
                // Signal trampoline / boolean / G augmentation: no data.
                b'B' | b'S' | b'G' => {}
                _ => return None,
            }
            if pos > end {
                return None;
            }
        }
    }
    Some(info)
}

/// Parse the CIE record at the start of `bytes` (which begins with
/// the record length field). `addr_size` is 8 for ELF64/PE64 and 4
/// for 32-bit targets, unless the CIE itself (version 4) overrides it.
pub fn parse_cie(bytes: &[u8], addr_size: usize) -> Option<CieInfo> {
    let recs = records(bytes);
    let rec = recs.first()?;
    if rec.cie_id != 0 {
        return None;
    }
    parse_cie_record(bytes, rec, addr_size, 0)
}

/// Parse one FDE record at the start of `bytes` against `cie`
/// (`None` = absent CIE: absptr initial location, no augmentation).
/// `addr_of_fde` is the loaded address of `bytes[0]`, used both as
/// the record's `fde_addr` and as the PC base for pcrel fields.
pub fn parse_fde_with_cie(
    bytes: &[u8],
    addr_of_fde: u64,
    addr_size: usize,
    cie: Option<&CieInfo>,
) -> Option<FdeInfo> {
    let default_cie = CieInfo {
        version: 1,
        augmentation: String::new(),
        addr_size: norm_addr_size(addr_size),
        personality: None,
        personality_enc: DW_EH_PE_OMIT,
        lsda_enc: DW_EH_PE_OMIT,
        fde_enc: DW_EH_PE_ABSPTR,
        has_augmentation_data: false,
    };
    let cie = cie.unwrap_or(&default_cie);
    let recs = records(bytes);
    let rec = *recs.first()?;
    let end = rec.total.min(bytes.len());
    let mut pos = rec.len_field_size + rec.cie_id_size;
    let pc = addr_of_fde.wrapping_add(pos as u64);
    let start = decode_encoded(bytes, &mut pos, cie.fde_enc, pc, cie.addr_size)?;
    // address_range is a length: format nibble only, never pcrel.
    let range = decode_encoded(bytes, &mut pos, cie.fde_enc & 0x0f, 0, cie.addr_size)?;
    let mut lsda = None;
    if cie.has_augmentation_data {
        let aug_len = read_uleb128(bytes, &mut pos)?;
        let aug_end = pos.checked_add(aug_len as usize)?;
        if cie.lsda_enc != DW_EH_PE_OMIT {
            if aug_end > end {
                return None;
            }
            let pc = addr_of_fde.wrapping_add(pos as u64);
            lsda = decode_encoded(bytes, &mut pos, cie.lsda_enc, pc, cie.addr_size);
        }
    }
    Some(FdeInfo {
        start,
        end: start.wrapping_add(range),
        personality: cie.personality,
        lsda,
        fde_addr: addr_of_fde,
    })
}

/// Parse one FDE record at the start of `bytes`, with no CIE
/// available: an 8-byte absptr `initial_location` (ELF64/PE64
/// default). Prefer [`parse_eh_frame`] for whole sections, which
/// resolves each FDE against its CIE and takes an address size.
pub fn parse_fde(bytes: &[u8], addr_of_fde: u64) -> Option<FdeInfo> {
    parse_fde_with_cie(bytes, addr_of_fde, 8, None)
}

/// Walk a whole `.eh_frame` section and collect its FDEs, skipping
/// CIEs (`CIE_id == 0`). `addr_size` is 8 for ELF64/PE64, 4 for
/// 32-bit targets. The slice is assumed to start at address 0 for
/// pcrel encodings; use [`parse_eh_frame_at`] with the section's
/// loaded address for real images.
pub fn parse_eh_frame(bytes: &[u8], addr_size: usize) -> Vec<FdeInfo> {
    parse_eh_frame_at(bytes, addr_size, 0)
}

/// [`parse_eh_frame`] with `base` = loaded address of `bytes[0]`.
pub fn parse_eh_frame_at(bytes: &[u8], addr_size: usize, base: u64) -> Vec<FdeInfo> {
    let addr_size = norm_addr_size(addr_size);
    let recs = records(bytes);
    let mut cies: HashMap<usize, CieInfo> = HashMap::new();
    for rec in &recs {
        if rec.cie_id == 0 {
            if let Some(cie) = parse_cie_record(bytes, rec, addr_size, base) {
                cies.insert(rec.start, cie);
            }
        }
    }
    let mut out = Vec::new();
    for rec in &recs {
        if rec.cie_id == 0 {
            continue;
        }
        // In .eh_frame the FDE's CIE_pointer counts back from its own
        // field; accept the .debug_frame (section offset) and
        // record-relative spellings too, so hand-built tables work.
        let field_off = rec.start + rec.len_field_size;
        let cie_ptr = usize::try_from(rec.cie_id).ok();
        let candidates = [
            cie_ptr.and_then(|v| field_off.checked_sub(v)),
            cie_ptr.and_then(|v| rec.start.checked_sub(v)),
            cie_ptr,
        ];
        let cie = candidates
            .into_iter()
            .flatten()
            .find_map(|off| cies.get(&off));
        let slice = &bytes[rec.start..rec.start + rec.total];
        let fde_addr = base.wrapping_add(rec.start as u64);
        if let Some(info) = parse_fde_with_cie(slice, fde_addr, addr_size, cie) {
            out.push(info);
        }
    }
    out
}

/// Parse a PE `.pdata` section into `(BeginAddress, EndAddress,
/// UnwindInfoAddress)` RVA triplets, 12 little-endian bytes each.
/// A trailing partial triplet is ignored; zero triplets are kept
/// (callers filter them).
pub fn parse_pdata(bytes: &[u8]) -> Vec<(u32, u32, u32)> {
    bytes
        .chunks_exact(12)
        .map(|c| {
            (
                u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
                u32::from_le_bytes([c[8], c[9], c[10], c[11]]),
            )
        })
        .collect()
}

/// One-line summary of the `UNWIND_INFO` header at `off` in `bytes`,
/// e.g. `UNWIND_INFO v1 flags=EHANDLER prolog=0x8 codes=3 frame=rbp
/// frame_off=0x20 handler=0x1234`. Out-of-bounds input yields an
/// `out-of-bounds` string instead of panicking. The handler RVA is
/// only decoded for version 1 (later versions interleave epilogue
/// code slots before it).
pub fn unwind_info_summary(bytes: &[u8], off: usize) -> String {
    let Some(header) = bytes.get(off..off + 4) else {
        return format!("UNWIND_INFO out-of-bounds at offset {off:#x}");
    };
    let version = header[0] & 0x07;
    let flags = header[0] >> 3;
    let prolog = header[1];
    let codes = header[2];
    let frame_reg = usize::from(header[3] & 0x0f);
    let frame_off = u32::from(header[3] >> 4) * 16;
    // FrameRegister 0 = none; nonzero uses the UNWIND_CODE OpInfo
    // numbering (1=RCX, 2=RDX, ..., 5=RBP, ..., 15=R15), so RAX
    // (OpInfo 0) is unreachable here and index 0 reads "none".
    const REG_NAMES: [&str; 16] = [
        "none", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    let mut flag_names: Vec<&str> = Vec::new();
    if flags & UNW_FLAG_EHANDLER != 0 {
        flag_names.push("EHANDLER");
    }
    if flags & UNW_FLAG_UHANDLER != 0 {
        flag_names.push("UHANDLER");
    }
    if flags & UNW_FLAG_CHAININFO != 0 {
        flag_names.push("CHAININFO");
    }
    let flags_text = if flag_names.is_empty() {
        "none".to_string()
    } else {
        flag_names.join(",")
    };
    let mut summary = format!(
        "UNWIND_INFO v{version} flags={flags_text} prolog={prolog:#x} codes={codes} \
         frame={} frame_off={frame_off:#x}",
        REG_NAMES[frame_reg]
    );
    if version == 1 && flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER | UNW_FLAG_CHAININFO) != 0 {
        let slots = (usize::from(codes) + 1) & !1;
        let tail_off = off + 4 + slots * 2;
        if let Some(raw) = bytes.get(tail_off..tail_off + 4) {
            let rva = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if flags & UNW_FLAG_CHAININFO != 0
                && flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) == 0
            {
                summary.push_str(&format!(" chained_begin={rva:#x}"));
            } else {
                summary.push_str(&format!(" handler={rva:#x}"));
            }
        }
    }
    summary
}

fn norm_section_name(name: &str) -> String {
    name.trim()
        .trim_start_matches('.')
        .trim_start_matches('_')
        .to_ascii_lowercase()
}

fn addr_size_for(db: &Database) -> usize {
    match db.isa.as_str() {
        "i386" | "aarch32" | "aarch32be" | "rv32" | "arc" | "avr8" | "mips" | "mipsbe"
        | "micromips" | "micromipsbe" | "mips16" | "mips16be" | "ppc32" | "ppc32le" | "sh4"
        | "mc68k" => 4,
        _ => 8,
    }
}

fn in_exec_segment(db: &Database, start: u64, end: u64) -> bool {
    db.segments
        .iter()
        .any(|seg| seg.executable && seg.contains(start) && end <= seg.end())
}

/// Candidate ranges with their source label, filtered to ranges in
/// an executable segment whose start is not an existing function.
fn collect_ranges(db: &Database) -> Vec<(u64, u64, &'static str)> {
    let mut ranges: Vec<(u64, u64, &'static str)> = Vec::new();
    let addr_size = addr_size_for(db);
    let mut hdr_starts: Vec<u64> = Vec::new();

    // DWARF sources kept by name: debug_sections (ELF loader stores
    // only `.debug_*` there today, so these hit loaders/projects
    // that stash eh_frame under such names) ...
    for (name, data) in &db.debug_sections {
        match norm_section_name(name).as_str() {
            "eh_frame" | "debug_eh_frame" => {
                for fde in parse_eh_frame(data, addr_size) {
                    ranges.push((fde.start, fde.end, ".eh_frame"));
                }
            }
            "eh_frame_hdr" | "debug_eh_frame_hdr" => {
                hdr_starts.extend(parse_eh_frame_hdr(data).into_iter().map(|(loc, _)| loc));
            }
            _ => {}
        }
    }
    // ... and segments actually named for the section (base known).
    for seg in &db.segments {
        match norm_section_name(&seg.name).as_str() {
            "eh_frame" => {
                for fde in parse_eh_frame_at(&seg.data, addr_size, seg.addr) {
                    ranges.push((fde.start, fde.end, ".eh_frame"));
                }
            }
            "eh_frame_hdr" => {
                hdr_starts.extend(
                    parse_eh_frame_hdr_at(&seg.data, seg.addr)
                        .into_iter()
                        .map(|(loc, _)| loc),
                );
            }
            "pdata" => {
                let triplets = parse_pdata(&seg.data);
                let base = pe_image_base_guess(db, &triplets);
                for (begin, end, _) in triplets {
                    if end > begin {
                        ranges.push((
                            base.wrapping_add(u64::from(begin)),
                            base.wrapping_add(u64::from(end)),
                            ".pdata",
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    // A bare .eh_frame_hdr gives starts only: bound each by the
    // next start, or by the end of its executable segment.
    hdr_starts.sort_unstable();
    hdr_starts.dedup();
    for (i, &start) in hdr_starts.iter().enumerate() {
        let mut end = db
            .segments
            .iter()
            .find(|seg| seg.executable && seg.contains(start))
            .map(|seg| seg.end())
            .unwrap_or(0);
        if let Some(&next) = hdr_starts.get(i + 1) {
            if next > start && (end == 0 || next < end) {
                end = next;
            }
        }
        if end > start {
            ranges.push((start, end, ".eh_frame"));
        }
    }

    let existing: HashSet<u64> = db.functions.iter().map(|f| f.addr).collect();
    ranges.retain(|&(start, end, _)| {
        start != 0 && end > start && !existing.contains(&start) && in_exec_segment(db, start, end)
    });
    ranges.sort_by_key(|&(start, end, _)| (start, end));
    ranges.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    ranges
}

/// The database does not store the PE image base or section RVAs
/// (only segment VAs), so guess it: try the usual first-section
/// RVA (0x1000) and the already-a-virtual-address reading, and keep
/// the candidate under which the most triplets land inside an
/// executable segment.
fn pe_image_base_guess(db: &Database, triplets: &[(u32, u32, u32)]) -> u64 {
    if triplets.is_empty() {
        return 0;
    }
    let mut candidates: Vec<u64> = Vec::new();
    if let Some(min_addr) = db.segments.iter().map(|seg| seg.addr).min() {
        candidates.push(min_addr.saturating_sub(0x1000));
    }
    if let Some(text) = db
        .segments
        .iter()
        .find(|seg| norm_section_name(&seg.name) == "text")
    {
        candidates.push(text.addr.saturating_sub(0x1000));
    }
    candidates.push(0);
    candidates.dedup();
    let mut best = 0u64;
    let mut best_score = 0usize;
    for base in candidates {
        let score = triplets
            .iter()
            .filter(|&&(begin, end, _)| {
                end > begin
                    && in_exec_segment(
                        db,
                        base.wrapping_add(u64::from(begin)),
                        base.wrapping_add(u64::from(end)),
                    )
            })
            .count();
        if score > best_score {
            best_score = score;
            best = base;
        }
    }
    best
}

/// Function ranges recoverable from unwind metadata that are not
/// already function starts, for callers that want to materialise
/// functions themselves (`apply` only reports them).
pub fn recovered_ranges(db: &Database) -> Vec<(u64, u64)> {
    collect_ranges(db)
        .into_iter()
        .map(|(start, end, _)| (start, end))
        .collect()
}

/// Report `[SEH]` load messages for function ranges recovered from
/// `.eh_frame`/`.eh_frame_hdr`/`.pdata` metadata present in `db`,
/// plus a `[SEH] personality <name>` line for each personality /
/// SEH-handler symbol among the imports and functions. No
/// `Function` entries are created (instruction decoding belongs to
/// the loaders); use [`recovered_ranges`] to fetch the ranges.
/// Like `symbols::apply`, the messages are returned for the caller
/// to extend `db.load_messages` with (as `formats::finalize` does).
pub fn apply(db: &mut Database) -> Vec<String> {
    let mut msgs: Vec<String> = Vec::new();
    for (start, end, source) in collect_ranges(db) {
        msgs.push(format!(
            "[SEH] recovered function range {start:#x}-{end:#x} from {source}"
        ));
    }
    const PERSONALITY_NEEDLES: [&str; 3] =
        ["__gxx_personality", "__gcc_personality", "_except_handler"];
    let mut seen_personality: HashSet<String> = HashSet::new();
    let names = db
        .imports
        .iter()
        .map(|imp| &imp.name)
        .chain(db.functions.iter().map(|func| &func.name));
    for name in names {
        if PERSONALITY_NEEDLES.iter().any(|n| name.contains(*n))
            && seen_personality.insert(name.clone())
        {
            msgs.push(format!("[SEH] personality {name}"));
        }
    }
    msgs
}
