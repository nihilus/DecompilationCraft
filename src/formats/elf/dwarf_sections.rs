//! DWARF, stab, debuglink and unwind section extraction.

use super::headers::Section;
use crate::model::Database;

pub(super) fn collect_debug_sections(db: &mut Database, bytes: &[u8], sections: &[Section]) {
    let section_bytes = |sec: &Section| -> Option<&[u8]> {
        sec.offset
            .checked_add(sec.size)
            .and_then(|end| bytes.get(sec.offset as usize..end as usize))
    };
    for sec in sections {
        if let Some(rest) = sec.name.strip_prefix(".debug_") {
            if let Some(data) = section_bytes(sec) {
                db.debug_sections
                    .push((format!("debug_{rest}"), data.to_vec()));
            }
        } else if sec.name == ".stab"
            || sec.name == ".stabstr"
            || sec.name == ".gnu_debuglink"
            || sec.name == ".gnu_debugaltlink"
        {
            if let Some(data) = section_bytes(sec) {
                db.debug_sections
                    .push((sec.name.trim_start_matches('.').to_string(), data.to_vec()));
            }
        } else if sec.name == ".eh_frame"
            || sec.name == ".eh_frame_hdr"
            || sec.name == ".MIPS.abiflags"
        {
            if let Some(data) = section_bytes(sec) {
                db.debug_sections
                    .push((sec.name.trim_start_matches('.').to_string(), data.to_vec()));
            }
        }
    }
}
