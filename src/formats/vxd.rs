//! VxD (Windows virtual device driver) loader.
//!
//! A VxD is a Linear Executable: an MZ stub whose `e_lfanew` (u32 at
//! 0x3C) points at an `LE` header (fileformats.org `program/vxd` and
//! `program/exe/le`; Geoff Chappell's WfW 3.11 VxD loading notes).
//! Generic LE/LX files are DOS extenders and OS/2 programs, so `LE`
//! alone is not claimed here. The VxD characteristics are:
//!
//! * CPU type at header+0x08 is 2..=4 (80386/80486/586; 1 is 80286);
//! * and at least one VxD marker (fileformats.org: "A file is a VxD
//!   when its module type says so or when its system is Windows
//!   386", since some linkers leave the type at "library"):
//!   target OS at header+0x0A is 4, "Windows 386" (1 is OS/2 -- what
//!   DOS4GW-bound LE files say -- 2 Windows, 3 DOS 4.x), or the
//!   module flags at header+0x10 carry 0x38000 (the dynamically
//!   loadable driver type), or the VxD fields at header+0xC0/+0xC2
//!   hold a DDK SDK version (0x0300..=0x030A or 0x0400..=0x040A; the
//!   first word is the requested device number, copied there by
//!   ADDHDR.EXE -- Microsoft's linker leaves both zero).
//!
//! Object/segment extraction reuses the `lx.rs` pattern standalone
//! (page size at +0x28, object table at +0x40/+0x44, 24-byte object
//! entries, data pages at +0x80, entry object/EIP at +0x18/+0x1C),
//! with checked arithmetic throughout. For a VxD the first entry in
//! the entry table points at the Device Descriptor Block, so `entry`
//! here is informational only.

use super::{BinaryFormat, segment};
use crate::model::Database;
use std::path::PathBuf;

pub struct VxdLoader;

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

struct Header {
    off: usize,
    sig_lx: bool,
    cpu: u16,
    os: u16,
    page_size: u32,
    obj_count: u32,
    obj_table: usize,
    data_pages_off: u32,
    vxd_id: u16,
    sdk_version: u16,
}

/// The LE/LX header at `e_lfanew`, only when it carries the VxD
/// characteristics above.
fn parse_header(bytes: &[u8]) -> Option<Header> {
    if bytes.len() < 0x40 || bytes.get(..2)? != b"MZ" {
        return None;
    }
    let off = usize::try_from(u32le(bytes, 0x3c)?).ok()?;
    let at = |rel: usize| off.checked_add(rel);
    let sig_lx = match bytes.get(at(0)?..at(0)?.checked_add(2)?)? {
        b"LE" => false,
        b"LX" => true,
        _ => return None,
    };
    // Little-endian header (byte/word order 0), format level 0.
    if *bytes.get(at(2)?)? != 0 || *bytes.get(at(3)?)? != 0 {
        return None;
    }
    if u32le(bytes, at(4)?)? != 0 {
        return None;
    }
    let cpu = u16le(bytes, at(0x08)?)?;
    if !(2..=4).contains(&cpu) {
        return None;
    }
    let os = u16le(bytes, at(0x0a)?)?;
    let flags = u32le(bytes, at(0x10)?)?;
    let page_size = u32le(bytes, at(0x28)?)?;
    if page_size == 0 || page_size > 1 << 20 || !page_size.is_power_of_two() {
        return None;
    }
    let obj_count = u32le(bytes, at(0x44)?)?;
    if obj_count == 0 || obj_count >= 65536 {
        return None;
    }
    let obj_table = at(usize::try_from(u32le(bytes, at(0x40)?)?).ok()?)?;
    let obj_bytes = usize::try_from(obj_count).ok()?.checked_mul(24)?;
    if obj_table.checked_add(obj_bytes)? > bytes.len() {
        return None;
    }
    let vxd_id = u16le(bytes, at(0xc0)?).unwrap_or(0);
    let sdk_version = u16le(bytes, at(0xc2)?).unwrap_or(0);
    let dynamic_driver = flags & 0x0003_8000 == 0x0003_8000;
    let sdk_known =
        (0x0300..=0x030a).contains(&sdk_version) || (0x0400..=0x040a).contains(&sdk_version);
    if !(os == 4 && (dynamic_driver || sdk_known)) {
        return None;
    }
    Some(Header {
        off,
        sig_lx,
        cpu,
        os,
        page_size,
        obj_count,
        obj_table,
        data_pages_off: u32le(bytes, at(0x80)?)?,
        vxd_id,
        sdk_version,
    })
}

impl BinaryFormat for VxdLoader {
    fn id(&self) -> &'static str {
        "vxd"
    }
    fn name(&self) -> &'static str {
        "VxD (Windows virtual device driver)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        parse_header(bytes).is_some()
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let h = parse_header(bytes).ok_or("not a VxD file")?;
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "driver.vxd".into());
        let mut db = Database::new(&title, "Intel 80386 (VxD)");
        db.path = path;
        db.format = self.id().to_string();
        db.isa = "i386".to_string();
        let page_size = h.page_size as u64;
        for i in 0..h.obj_count.min(4096) as usize {
            let Some(e) = h.obj_table.checked_add(i.saturating_mul(24)) else {
                break;
            };
            let Some(end) = e.checked_add(24) else { break };
            if end > bytes.len() {
                break;
            }
            let vsize = u32le(bytes, e).unwrap_or(0) as u64;
            let base = u32le(bytes, e + 4).unwrap_or(0) as u64;
            let page_map = u32le(bytes, e + 12).unwrap_or(0) as u64;
            let page_count = u32le(bytes, e + 16).unwrap_or(0) as u64;
            let mut data = Vec::new();
            if page_map > 0 {
                for p in 0..page_count.min(65536) {
                    let page_idx = (page_map - 1).saturating_add(p);
                    let Some(file_off) = page_idx
                        .checked_mul(page_size)
                        .and_then(|d| (h.data_pages_off as u64).checked_add(d))
                    else {
                        break;
                    };
                    let Ok(fo) = usize::try_from(file_off) else {
                        break;
                    };
                    let Some(chunk) = bytes.get(fo..) else {
                        break;
                    };
                    let take = chunk.len().min(h.page_size as usize);
                    data.extend_from_slice(&chunk[..take]);
                    if take < h.page_size as usize {
                        break;
                    }
                }
            }
            if vsize > 0 && data.len() as u64 > vsize {
                data.truncate(vsize as usize);
            }
            db.segments.push(segment(
                &format!("obj{i}"),
                base,
                data,
                h.data_pages_off as u64,
                true,
                true,
            ));
        }
        if db.segments.is_empty() {
            db.segments
                .push(segment("file", 0, bytes.to_vec(), 0, false, false));
        }
        let entry_obj = u32le(bytes, h.off + 0x18).unwrap_or(0) as u64;
        let entry_eip = u32le(bytes, h.off + 0x1c).unwrap_or(0) as u64;
        db.entry = entry_obj
            .saturating_sub(1)
            .saturating_mul(0x10000)
            .saturating_add(entry_eip);
        db.load_messages.push(format!(
            "[VxD] Windows virtual device driver detected ({} header at {:#x}, \
             CPU type {}, target OS {}, VxD device ID {:#06x}, DDK SDK {:#06x}, \
             {} object(s)).",
            if h.sig_lx { "LX" } else { "LE" },
            h.off,
            h.cpu,
            h.os,
            h.vxd_id,
            h.sdk_version,
            db.segments.len()
        ));
        db.strings = super::scan_ascii_strings(bytes, 0, 4 * 1024 * 1024, 2000);
        Ok(db)
    }
}
