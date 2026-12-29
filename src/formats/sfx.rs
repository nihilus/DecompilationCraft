//! WinZip / PKWARE self-extracting (SFX) archives: an MZ/PE extraction
//! stub with a ZIP archive appended as an overlay. Detection validates
//! the end-of-central-directory (EOCD) record at EOF; payload recovery
//! uses the shared bounded ZIP parser and the in-tree RFC 1951 decoder.
//!
//! Zip64 and encrypted entries are reported as notes rather than
//! unpacked; there is no WinZip stub-specific decoding beyond the ZIP
//! container itself.

use super::zip;
use crate::formats::inflate::inflate_bounded_consumed;
use crate::symbols::dwarf::crc32_ieee;

pub const MAX_MEMBER_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum recursive `load_with` depth for nested SFX payloads.
pub const MAX_SFX_DEPTH: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SfxPayloadKind {
    Pe,
    Elf,
    Zip,
    Text,
    Other,
}

#[derive(Clone, Debug)]
pub struct SfxInfo {
    pub eocd_offset: usize,
    pub central_dir_offset: usize,
    pub central_dir_size: usize,
    pub entries: usize,
    pub methods: Vec<u16>,
}

impl SfxInfo {
    /// Short method summary for `[SFX]` load messages, e.g.
    /// `"stored, deflated"` or `"deflated (2), stored (1)"`.
    pub fn methods_label(&self) -> String {
        let mut counts: Vec<(u16, usize)> = Vec::new();
        for &m in &self.methods {
            if let Some(row) = counts.iter_mut().find(|(k, _)| *k == m) {
                row.1 += 1;
            } else {
                counts.push((m, 1));
            }
        }
        let mut labels: Vec<String> = counts
            .into_iter()
            .map(|(m, n)| {
                let name = match m {
                    0 => "stored".to_string(),
                    8 => "deflated".to_string(),
                    _ => format!("method {m}"),
                };
                if n == 1 {
                    name
                } else {
                    format!("{name} ({n})")
                }
            })
            .collect();
        if labels.is_empty() {
            labels.push("none".to_string());
        }
        labels.join(", ")
    }
}

#[derive(Clone, Debug)]
pub struct SfxMember {
    pub name: String,
    pub method: u16,
    pub kind: SfxPayloadKind,
    /// Extracted bytes; empty for skipped or rejected entries.
    pub data: Vec<u8>,
    /// Reason the entry was not extracted, when applicable.
    pub note: Option<String>,
}

impl SfxMember {
    pub fn rejected(name: impl Into<String>, method: u16, note: impl Into<String>) -> Self {
        SfxMember {
            name: name.into(),
            method,
            kind: SfxPayloadKind::Other,
            data: Vec::new(),
            note: Some(note.into()),
        }
    }

    pub fn is_binary(&self) -> bool {
        matches!(self.kind, SfxPayloadKind::Pe | SfxPayloadKind::Elf)
            && !self.data.is_empty()
            && self.note.is_none()
    }
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

/// True for an MZ/PE executable (the SFX stub).
pub fn is_mz_pe(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
        && u32le(bytes, 0x3c).is_some_and(|pe| {
            usize::try_from(pe).is_ok_and(|o| bytes.get(o..o + 4) == Some(b"PE\0\0"))
        })
}

/// Detect a WinZip/PKWARE SFX by requiring an MZ/PE stub and a valid
/// EOCD at EOF whose central directory parses cleanly within caps.
pub fn detect_sfx(bytes: &[u8]) -> Option<SfxInfo> {
    if !is_mz_pe(bytes) {
        return None;
    }
    let eocd = zip::find_eocd(bytes).ok()?;
    let entries = zip::central_entries(bytes, &eocd).ok()?;
    Some(SfxInfo {
        eocd_offset: eocd.offset,
        central_dir_offset: eocd.cd_offset,
        central_dir_size: eocd.cd_size,
        entries: entries.len(),
        methods: entries.iter().map(|e| e.method).collect(),
    })
}

fn classify_payload(data: &[u8]) -> SfxPayloadKind {
    if is_mz_pe(data) {
        return SfxPayloadKind::Pe;
    }
    if data.starts_with(b"\x7fELF") {
        return SfxPayloadKind::Elf;
    }
    if data.starts_with(zip::LFH_SIG) || data.starts_with(zip::EOCD_SIG) {
        return SfxPayloadKind::Zip;
    }
    if !data.is_empty()
        && data
            .iter()
            .all(|&b| (0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r')
    {
        return SfxPayloadKind::Text;
    }
    SfxPayloadKind::Other
}

fn eocd_note(bytes: &[u8]) -> Option<SfxMember> {
    if !is_mz_pe(bytes) || !bytes.windows(4).any(|w| w == zip::EOCD_SIG) {
        return None;
    }
    match zip::find_eocd(bytes) {
        Ok(e) => match zip::central_entries(bytes, &e) {
            Ok(_) => None,
            Err(err) => Some(SfxMember::rejected("<central directory>", 0, err)),
        },
        Err(err) => Some(SfxMember::rejected("<EOCD>", 0, err)),
    }
}

/// Extract central-directory members of an SFX archive. Every failure is
/// reported as a rejected `SfxMember` with a note; extraction never
/// panics and never exceeds the per-member or cumulative output caps.
pub fn extract_payloads(bytes: &[u8]) -> Vec<SfxMember> {
    let Ok(eocd) = zip::find_eocd(bytes) else {
        return eocd_note(bytes).into_iter().collect();
    };
    let Ok(entries) = zip::central_entries(bytes, &eocd) else {
        return eocd_note(bytes).into_iter().collect();
    };
    let mut out = Vec::with_capacity(entries.len());
    let mut total: usize = 0;
    for entry in &entries {
        let name = entry.name.clone();
        if zip::is_unsafe_path(&name) {
            out.push(SfxMember::rejected(
                name,
                entry.method,
                "unsafe path, skipped",
            ));
            continue;
        }
        if entry.flags & 1 != 0 {
            out.push(SfxMember::rejected(
                name,
                entry.method,
                "encrypted entry, not unpacked",
            ));
            continue;
        }
        if entry.comp_size == u32::MAX as usize
            || entry.uncomp_size == u32::MAX as usize
            || zip::has_zip64_extra(entry.extra)
        {
            out.push(SfxMember::rejected(
                name,
                entry.method,
                "Zip64 entry, not unpacked",
            ));
            continue;
        }
        if entry.uncomp_size > MAX_MEMBER_BYTES {
            out.push(SfxMember::rejected(
                name,
                entry.method,
                format!(
                    "declared size {} exceeds {MAX_MEMBER_BYTES}-byte member cap",
                    entry.uncomp_size
                ),
            ));
            continue;
        }
        if total.saturating_add(entry.uncomp_size) > MAX_TOTAL_BYTES {
            out.push(SfxMember::rejected(
                name,
                entry.method,
                format!("declared size would exceed {MAX_TOTAL_BYTES}-byte total cap"),
            ));
            continue;
        }
        let range = match zip::entry_data_range(bytes, entry) {
            Ok(r) => r,
            Err(err) => {
                out.push(SfxMember::rejected(name, entry.method, err));
                continue;
            }
        };
        let comp = &bytes[range];
        let remaining = MAX_TOTAL_BYTES - total;
        let cap = MAX_MEMBER_BYTES.min(remaining);
        let data = match entry.method {
            0 => {
                if comp.len() != entry.uncomp_size {
                    out.push(SfxMember::rejected(
                        name,
                        entry.method,
                        format!(
                            "stored size {} != declared {} bytes",
                            comp.len(),
                            entry.uncomp_size
                        ),
                    ));
                    continue;
                }
                comp.to_vec()
            }
            8 => match inflate_bounded_consumed(comp, Some(cap)) {
                Ok((_data, consumed)) if consumed != comp.len() => {
                    out.push(SfxMember::rejected(
                        name,
                        entry.method,
                        format!("DEFLATE stream consumed {consumed} of {} bytes", comp.len()),
                    ));
                    continue;
                }
                Ok((data, _)) if data.len() != entry.uncomp_size => {
                    out.push(SfxMember::rejected(
                        name,
                        entry.method,
                        format!(
                            "deflated to {} bytes but declared {} bytes",
                            data.len(),
                            entry.uncomp_size
                        ),
                    ));
                    continue;
                }
                Ok((data, _)) => data,
                Err(err) => {
                    out.push(SfxMember::rejected(
                        name,
                        entry.method,
                        format!("DEFLATE failed: {err}"),
                    ));
                    continue;
                }
            },
            m => {
                out.push(SfxMember::rejected(
                    name,
                    entry.method,
                    format!("unsupported compression method {m}"),
                ));
                continue;
            }
        };
        let actual_crc = crc32_ieee(&data);
        if actual_crc != entry.crc32 {
            out.push(SfxMember::rejected(
                name,
                entry.method,
                format!(
                    "CRC-32 mismatch (stored {:08X}, computed {actual_crc:08X})",
                    entry.crc32
                ),
            ));
            continue;
        }
        total += data.len();
        let kind = classify_payload(&data);
        out.push(SfxMember {
            name,
            method: entry.method,
            kind,
            data,
            note: None,
        });
    }
    out
}

/// First recovered PE or ELF payload, preferred in that order for an
/// MZ/PE SFX stub.
pub fn embedded_binary(members: &[SfxMember]) -> Option<&SfxMember> {
    members
        .iter()
        .find(|m| m.kind == SfxPayloadKind::Pe && m.is_binary())
        .or_else(|| {
            members
                .iter()
                .find(|m| m.kind == SfxPayloadKind::Elf && m.is_binary())
        })
}

/// Heuristic for "the outer PE is only an SFX extraction stub": the PE
/// loader produced no named exports and at most two functions (a minimal
/// `start` stub and/or one auto-named helper). A PE with real exported
/// functions or a swept entry body is loaded on its own terms.
pub fn is_sfx_stub(db: &crate::model::Database) -> bool {
    db.functions.len() <= 2
        && db.functions.iter().all(|f| {
            f.name == "start" || f.name.starts_with("sub_") || f.name.starts_with("tls_callback_")
        })
}

/// Human-readable notes for skipped entries (encryption, Zip64,
/// traversal, CRC/cap failures) plus brief extraction notices.
pub fn extraction_messages(members: &[SfxMember]) -> Vec<String> {
    let mut msgs = Vec::new();
    for m in members {
        if let Some(note) = &m.note {
            msgs.push(format!("[SFX] {}: {note}", m.name));
        } else if m.kind != SfxPayloadKind::Other && !m.data.is_empty() {
            msgs.push(format!(
                "[SFX] extracted {} ({} bytes, {:?})",
                m.name,
                m.data.len(),
                m.kind
            ));
        }
    }
    msgs
}
