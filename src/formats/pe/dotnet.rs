//! CLR runtime header (14): managed PE header reporting.

use super::headers::{PeInfo, rd16, rd32};
use crate::model::Database;

pub(super) fn apply_clr_header(db: &mut Database, bytes: &[u8], info: &PeInfo) {
    // CLR runtime header (directory 14, IMAGE_COR20_HEADER):
    // managed PE detection for the native loader. `dotnet.rs`
    // owns the metadata parse (and compiler ID); here the header
    // fields and flags are only surfaced as load messages. The
    // full header is 72 bytes (`cb`); a directory or `cb` smaller
    // than that, or a header the file bytes truncate, is skipped
    // silently. Subdirectory RVAs are validated with `rva_to_off`
    // before a signature / VTableFixups claim is made.
    let (clr_rva, clr_size) = info.dir(bytes, 14);
    if clr_rva != 0 {
        if let Some(at) = info.rva_to_off(clr_rva) {
            let cb = rd32(bytes, at).unwrap_or(0);
            if cb >= 72 && (clr_size == 0 || clr_size >= 72) {
                if let (
                    Some(major),
                    Some(minor),
                    Some(md_rva),
                    Some(md_size),
                    Some(flags),
                    Some(entry_token),
                    Some(res_rva),
                    Some(res_size),
                    Some(sn_rva),
                    Some(sn_size),
                    Some(vt_rva),
                    Some(vt_size),
                ) = (
                    rd16(bytes, at + 4),
                    rd16(bytes, at + 6),
                    rd32(bytes, at + 8),
                    rd32(bytes, at + 12),
                    rd32(bytes, at + 16),
                    rd32(bytes, at + 20),
                    rd32(bytes, at + 24),
                    rd32(bytes, at + 28),
                    rd32(bytes, at + 32),
                    rd32(bytes, at + 36),
                    rd32(bytes, at + 48),
                    rd32(bytes, at + 52),
                ) {
                    let mut flag_names: Vec<&str> = Vec::new();
                    for (bit, name) in [
                        (0x0000_0001u32, "IL_ONLY"),
                        (0x0000_0002, "32BITREQUIRED"),
                        (0x0000_0004, "ILLIB"),
                        (0x0000_0008, "STRONGNAMESIGNED"),
                        (0x0000_0010, "NATIVEENTRYPOINT"),
                        (0x0001_0000, "TRACKDEBUGDATA"),
                        (0x0002_0000, "32BITPREFERRED"),
                    ] {
                        if flags & bit != 0 {
                            flag_names.push(name);
                        }
                    }
                    let flags_text = if flag_names.is_empty() {
                        "none".to_string()
                    } else {
                        flag_names.join("|")
                    };
                    db.load_messages.push(format!(
                            "[PE] .NET CLR header: runtime {major}.{minor}, cb {cb}, metadata RVA 0x{md_rva:X} ({md_size} bytes), flags 0x{flags:08X} ({flags_text}), entry token/RVA 0x{entry_token:08X}, resources RVA 0x{res_rva:X} ({res_size} bytes)"
                        ));
                    let sn_flag = flags & 0x8 != 0;
                    let sn_mapped = sn_rva != 0 && info.rva_to_off(u64::from(sn_rva)).is_some();
                    if sn_flag && sn_size > 0 && sn_mapped {
                        db.load_messages
                            .push(format!("[PE] strong-named (signature {sn_size} bytes)"));
                    } else if sn_flag {
                        db.load_messages.push(
                                "[PE] STRONGNAMESIGNED flag set but no strong-name signature (mismatch)"
                                    .to_string(),
                            );
                    } else if sn_size > 0 {
                        db.load_messages.push(format!(
                                "[PE] strong-name signature present ({sn_size} bytes) without STRONGNAMESIGNED flag (mismatch)"
                            ));
                    }
                    if vt_rva != 0 && vt_size > 0 {
                        if let Some(vt_at) = info.rva_to_off(u64::from(vt_rva)) {
                            // IMAGE_COR20_VTABLE_FIXUP is 8 bytes:
                            // RVA, Count (u16), Type (u16).
                            let entries = u64::from(vt_size) / 8;
                            let mut methods = 0u64;
                            let mut found = 0u64;
                            for i in 0..entries.min(100_000) {
                                let Some(count_off) = usize::try_from(i)
                                    .ok()
                                    .and_then(|i| i.checked_mul(8))
                                    .and_then(|o| vt_at.checked_add(o))
                                    .and_then(|o| o.checked_add(4))
                                else {
                                    break;
                                };
                                let Some(count) = rd16(bytes, count_off) else {
                                    break;
                                };
                                methods += u64::from(count);
                                found += 1;
                            }
                            db.load_messages.push(format!(
                                    "[PE] .NET VTableFixups: {methods} methods in {found} fixup(s) ({vt_size} bytes)"
                                ));
                        }
                    }
                }
            }
        }
    }
}
