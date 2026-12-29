//! Debug directory (6): CodeView/PDB records.

use super::headers::{PeInfo, rd32};
use crate::model::Database;

pub(super) fn apply_debug_directory(db: &mut Database, bytes: &[u8], info: &PeInfo) {
    // Debug directory (6): IMAGE_DEBUG_DIRECTORY entries (28
    // bytes each: characteristics, timestamp, major/minor
    // version, type at +12, size of data, address of raw data,
    // pointer to raw data). CodeView (type 2) RSDS/NB10 records
    // name the PDB in `db.pdb_path`, auto-resolved by
    // `crate::symbols`; surface the GUID/age here and hint
    // `--pdb` when the PDB sits next to the executable. Other
    // types (VC_FEATURE, misc) are only counted.
    let (dbg_rva, dbg_size) = info.dir(bytes, 6);
    if dbg_rva != 0 && dbg_size >= 28 {
        if let Some(at) = info.rva_to_off(dbg_rva) {
            let n = (dbg_size / 28).min(4096) as usize;
            let mut other_entries = 0usize;
            let mut vc_feature_entries = 0usize;
            for i in 0..n {
                let Some(e) = i.checked_mul(28).and_then(|o| at.checked_add(o)) else {
                    break;
                };
                let Some(typ) = rd32(bytes, e + 12) else {
                    break;
                };
                let size_data = rd32(bytes, e + 16).unwrap_or(0) as usize;
                let addr_data = rd32(bytes, e + 20).unwrap_or(0) as u64;
                let ptr_data = rd32(bytes, e + 24).unwrap_or(0) as usize;
                if typ == 2 {
                    let off = if ptr_data != 0 {
                        ptr_data
                    } else {
                        info.rva_to_off(addr_data).unwrap_or(0)
                    };
                    // RSDS: GUID + age + path. NB10 (pre-VC7
                    // writers): offset, signature, age, path.
                    let cv: Option<(String, String)> = if bytes.get(off..off + 4) == Some(b"RSDS")
                        && size_data >= 24
                    {
                        bytes.get(off + 4..off + 20).and_then(|g| {
                                    let slice = bytes.get(off + 24..off + size_data.min(4096))?;
                                    let end =
                                        slice.iter().position(|&x| x == 0).unwrap_or(slice.len());
                                    let guid = format!(
                                        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                                        u32::from_le_bytes(g[0..4].try_into().unwrap()),
                                        u16::from_le_bytes(g[4..6].try_into().unwrap()),
                                        u16::from_le_bytes(g[6..8].try_into().unwrap()),
                                        g[8],
                                        g[9],
                                        g[10],
                                        g[11],
                                        g[12],
                                        g[13],
                                        g[14],
                                        g[15],
                                    );
                                    let age = rd32(bytes, off + 20).unwrap_or(0);
                                    Some((
                                        String::from_utf8_lossy(&slice[..end]).into_owned(),
                                        format!("guid {guid} age {age}"),
                                    ))
                                })
                    } else if bytes.get(off..off + 4) == Some(b"NB10") && size_data >= 16 {
                        bytes.get(off + 16..off + size_data.min(4096)).map(|slice| {
                            let end = slice.iter().position(|&x| x == 0).unwrap_or(slice.len());
                            (
                                String::from_utf8_lossy(&slice[..end]).into_owned(),
                                format!(
                                    "NB10 offset {} signature {:#010x} age {}",
                                    rd32(bytes, off + 4).unwrap_or(0),
                                    rd32(bytes, off + 8).unwrap_or(0),
                                    rd32(bytes, off + 12).unwrap_or(0),
                                ),
                            )
                        })
                    } else {
                        None
                    };
                    if let Some((pdb_path, desc)) = cv {
                        if !pdb_path.is_empty() {
                            db.load_messages
                                .push(format!("[PE] CodeView PDB: {pdb_path} ({desc})"));
                            db.pdb_path = Some(pdb_path.clone());
                            if let Some(exe_dir) = db.path.as_ref().and_then(|p| p.parent()) {
                                // The recorded path uses Windows
                                // separators even on hosts where
                                // '\\' is not one, so strip by hand.
                                let base = pdb_path.rsplit(['\\', '/']).next().unwrap_or(&pdb_path);
                                if !base.is_empty() {
                                    let cand = exe_dir.join(base);
                                    if std::fs::metadata(&cand).is_ok() {
                                        db.load_messages.push(format!(
                                                "[PE] CodeView PDB found next to executable; pass --pdb {}",
                                                cand.display()
                                            ));
                                    }
                                }
                            }
                        }
                    }
                } else {
                    other_entries += 1;
                    if typ == 12 {
                        vc_feature_entries += 1;
                    }
                }
            }
            if other_entries != 0 {
                if vc_feature_entries != 0 {
                    db.load_messages.push(format!(
                            "[PE] debug directory: {other_entries} other entries ({vc_feature_entries} VC_FEATURE)"
                        ));
                } else {
                    db.load_messages.push(format!(
                        "[PE] debug directory: {other_entries} other entries"
                    ));
                }
            }
        }
    }
}
