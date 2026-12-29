//! ELF notes (build-id, ABI tag, GNU properties, core dumps),
//! program-header hardening and TLS template summaries.

use super::bounded_name;
use super::headers::{
    ET_DYN, ET_EXEC, PF_X, PT_GNU_EH_FRAME, PT_GNU_RELRO, PT_GNU_STACK, PT_INTERP, PT_TLS, Reader,
    SHT_REL, SHT_RELA, Section, Sym,
};
use super::push_load_message;
use super::relocs::{MAX_RELOCATION_ENTRIES, relocation_entsize};
use crate::model::Database;

// GNU note types (binutils-gdb include/elf/external.h, <elf.h>).
const NT_GNU_ABI_TAG: u32 = 1;
const NT_GNU_BUILD_ID: u32 = 3;
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
// GNU property types (<elf.h>).
const GNU_PROPERTY_STACK_SIZE: u32 = 1;
const GNU_PROPERTY_NO_COPY_ON_PROTECTED: u32 = 2;
const GNU_PROPERTY_1_NEEDED: u32 = 0xb000_8000;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const GNU_PROPERTY_X86_ISA_1_NEEDED: u32 = 0xc000_8002;
const GNU_PROPERTY_X86_ISA_1_USED: u32 = 0xc001_0002;

const PT_NOTE: u32 = 4;
const SHT_NOTE: u32 = 7;
const MAX_NOTE_ENTRIES: usize = 128;
const MAX_CORE_FILE_ENTRIES: usize = 1024;
const MAX_CORE_FILE_MESSAGES: usize = 16;
// Core-dump note types (<elf.h>: NT_PRSTATUS/NT_PRPSINFO/NT_FILE, and
// NT_X86_XSTATE). NT_FILE entries carry the mapped-file ranges.
const NT_PRSTATUS: u32 = 1;
const NT_PRPSINFO: u32 = 3;
const NT_FILE: u32 = 0x4649_4c45;
const NT_X86_XSTATE: u32 = 0x0202;

pub(super) fn process_program_headers(
    db: &mut Database,
    bytes: &[u8],
    r: &Reader<'_>,
    phoff: u64,
    phnum: u64,
    phentsize: u64,
    e_type: u16,
) -> Vec<(u64, u64, u64, u64)> {
    let is64 = r.is64;
    // Security-hardening program headers: PT_GNU_RELRO /
    // PT_GNU_STACK / PT_INTERP / PT_GNU_EH_FRAME presence, using
    // the same phdr field offsets as the PT_LOAD loop above.
    let mut relro_count = 0usize;
    let mut relro_range: Option<(u64, u64)> = None;
    let mut gnu_stack_executable: Option<bool> = None;
    let mut gnu_eh_frame_count = 0usize;
    let mut interpreter: Option<String> = None;
    // PT_TLS templates: (p_vaddr, p_filesz, p_memsz, p_align) each.
    let mut tls_segments: Vec<(u64, u64, u64, u64)> = Vec::new();
    for i in 0..phnum {
        let Some(base) = i
            .checked_mul(phentsize)
            .and_then(|step| phoff.checked_add(step))
        else {
            continue;
        };
        let Some(ptype) = r.u32(base) else { continue };
        match ptype {
            PT_GNU_RELRO => {
                relro_count += 1;
                if relro_range.is_none() {
                    let (vaddr, memsz, align) = if is64 {
                        (
                            r.u64(base + 16).unwrap_or(0),
                            r.u64(base + 40).unwrap_or(0),
                            r.u64(base + 48).unwrap_or(0),
                        )
                    } else {
                        (
                            r.u32(base + 8).unwrap_or(0) as u64,
                            r.u32(base + 20).unwrap_or(0) as u64,
                            r.u32(base + 28).unwrap_or(0) as u64,
                        )
                    };
                    let align = if align.is_power_of_two() {
                        align
                    } else {
                        0x1000
                    };
                    let end = vaddr
                        .checked_add(memsz)
                        .map(|e| align_up(e, align))
                        .unwrap_or(vaddr);
                    relro_range = Some((vaddr, end));
                }
            }
            PT_TLS => {
                let (vaddr, filesz, memsz, align) = if is64 {
                    (
                        r.u64(base + 16).unwrap_or(0),
                        r.u64(base + 32).unwrap_or(0),
                        r.u64(base + 40).unwrap_or(0),
                        r.u64(base + 48).unwrap_or(0),
                    )
                } else {
                    (
                        r.u32(base + 8).unwrap_or(0) as u64,
                        r.u32(base + 16).unwrap_or(0) as u64,
                        r.u32(base + 20).unwrap_or(0) as u64,
                        r.u32(base + 28).unwrap_or(0) as u64,
                    )
                };
                tls_segments.push((vaddr, filesz, memsz, align));
            }
            PT_GNU_STACK => {
                let flags = if is64 {
                    r.u32(base + 4).unwrap_or(0)
                } else {
                    r.u32(base + 24).unwrap_or(0)
                };
                gnu_stack_executable = Some(flags & PF_X != 0);
            }
            PT_GNU_EH_FRAME => {
                gnu_eh_frame_count += 1;
            }
            PT_INTERP => {
                if interpreter.is_none() {
                    let (off, filesz) = if is64 {
                        (r.u64(base + 8).unwrap_or(0), r.u64(base + 32).unwrap_or(0))
                    } else {
                        (
                            r.u32(base + 4).unwrap_or(0) as u64,
                            r.u32(base + 16).unwrap_or(0) as u64,
                        )
                    };
                    if let Some(end) = off.checked_add(filesz) {
                        if let Some(slice) = bytes.get(off as usize..end as usize) {
                            let stop = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                            let s = String::from_utf8_lossy(&slice[..stop]).into_owned();
                            if !s.is_empty() {
                                interpreter = Some(s);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if relro_count > 0 {
        match relro_range {
            Some((start, end)) => push_load_message(
                db,
                format!("[ELF] GNU_RELRO present ({relro_count} segments, {start:#x}..{end:#x})"),
            ),
            None => push_load_message(
                db,
                format!("[ELF] GNU_RELRO present ({relro_count} segments)"),
            ),
        }
    } else if e_type == ET_EXEC || e_type == ET_DYN {
        push_load_message(db, "[ELF] no GNU_RELRO".to_string());
    }
    match gnu_stack_executable {
        Some(true) => push_load_message(db, "[ELF] GNU_STACK executable stack".to_string()),
        Some(false) => push_load_message(db, "[ELF] GNU_STACK non-executable stack".to_string()),
        None => push_load_message(db, "[ELF] no GNU_STACK segment".to_string()),
    }
    if let Some(interp) = interpreter {
        // Database has no libc field: finalize's detect_libc
        // (formats/mod.rs) reports the libc from interpreter and
        // symbol markers as "[libc] ...", and db.compiler is
        // owned by detect_compiler_assembler_abi below (.comment),
        // so the interpreter is surfaced here as a message only.
        push_load_message(db, format!("[ELF] interpreter: {interp}"));
    }
    if gnu_eh_frame_count > 0 {
        push_load_message(
            db,
            format!("[ELF] GNU_EH_FRAME present ({gnu_eh_frame_count} segments)"),
        );
    }
    tls_segments
}

fn align_up(value: u64, align: u64) -> u64 {
    value.div_ceil(align) * align
}

fn slice_u32(data: &[u8], le: bool, pos: usize) -> Option<u32> {
    let s = data.get(pos..pos + 4)?;
    Some(if le {
        u32::from_le_bytes(s.try_into().ok()?)
    } else {
        u32::from_be_bytes(s.try_into().ok()?)
    })
}

fn slice_u64(data: &[u8], le: bool, pos: usize) -> Option<u64> {
    let s = data.get(pos..pos + 8)?;
    Some(if le {
        u64::from_le_bytes(s.try_into().ok()?)
    } else {
        u64::from_be_bytes(s.try_into().ok()?)
    })
}

fn abi_tag_os_name(os: u32) -> String {
    match os {
        0 => "Linux".to_string(),
        1 => "GNU/Hurd".to_string(),
        2 => "Solaris".to_string(),
        3 => "FreeBSD".to_string(),
        4 => "NetBSD".to_string(),
        other => format!("OS {other}"),
    }
}

fn named_feature_bits(bits: u32, table: &[(u32, &str)]) -> String {
    let mut names: Vec<String> = Vec::new();
    let mut known = 0u32;
    for (bit, name) in table {
        known |= bit;
        if bits & bit != 0 {
            names.push(name.to_string());
        }
    }
    let unknown = bits & !known;
    if unknown != 0 {
        names.push(format!("unknown {unknown:#x}"));
    }
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

fn decode_gnu_properties(desc: &[u8], le: bool, is64: bool, machine: u16) -> String {
    const X86_FEATURE_1: [(u32, &str); 4] =
        [(1, "IBT"), (2, "SHSTK"), (4, "LAM_U48"), (8, "LAM_U57")];
    const X86_ISA_1: [(u32, &str); 4] = [
        (1, "x86-64-baseline"),
        (2, "x86-64-v2"),
        (4, "x86-64-v3"),
        (8, "x86-64-v4"),
    ];
    const AARCH64_FEATURE_1: [(u32, &str); 2] = [(1, "BTI"), (2, "PAC")];
    let align = if is64 { 8usize } else { 4usize };
    let mut parts: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= desc.len() && parts.len() < 32 {
        let Some(pr_type) = slice_u32(desc, le, pos) else {
            break;
        };
        let Some(pr_datasz) = slice_u32(desc, le, pos + 4) else {
            break;
        };
        let data_pos = pos + 8;
        let Some(data_end) = data_pos.checked_add(pr_datasz as usize) else {
            break;
        };
        if data_end > desc.len() {
            break;
        }
        let data = &desc[data_pos..data_end];
        let word32 = slice_u32(data, le, 0).unwrap_or(0);
        let part = match pr_type {
            GNU_PROPERTY_STACK_SIZE => {
                let value = if is64 {
                    slice_u64(data, le, 0).unwrap_or(0)
                } else {
                    u64::from(word32)
                };
                format!("stack size {value:#x}")
            }
            GNU_PROPERTY_NO_COPY_ON_PROTECTED => "no copy relocation on protected".to_string(),
            GNU_PROPERTY_1_NEEDED => {
                if word32 & 1 != 0 {
                    "1_needed: indirect extern access".to_string()
                } else {
                    format!("1_needed: {word32:#x}")
                }
            }
            GNU_PROPERTY_X86_FEATURE_1_AND if machine == 3 || machine == 62 => {
                format!(
                    "x86 feature_1_and: {}",
                    named_feature_bits(word32, &X86_FEATURE_1)
                )
            }
            GNU_PROPERTY_X86_ISA_1_NEEDED if machine == 3 || machine == 62 => {
                format!(
                    "x86 isa_1_needed: {}",
                    named_feature_bits(word32, &X86_ISA_1)
                )
            }
            GNU_PROPERTY_X86_ISA_1_USED if machine == 3 || machine == 62 => {
                format!("x86 isa_1_used: {}", named_feature_bits(word32, &X86_ISA_1))
            }
            GNU_PROPERTY_AARCH64_FEATURE_1_AND if machine == 183 => {
                format!(
                    "aarch64 feature_1_and: {}",
                    named_feature_bits(word32, &AARCH64_FEATURE_1)
                )
            }
            _ => format!("type {pr_type:#010x} ({pr_datasz} bytes)"),
        };
        parts.push(part);
        let next = data_pos + align_up(pr_datasz as u64, align as u64) as usize;
        if next <= pos {
            break;
        }
        pos = next;
    }
    parts.join("; ")
}

fn walk_notes(data: &[u8], le: bool, align: u64, mut on_note: impl FnMut(&str, u32, &[u8])) {
    let align = align.max(1);
    let mut pos = 0usize;
    let mut entries = 0usize;
    while pos + 12 <= data.len() && entries < MAX_NOTE_ENTRIES {
        entries += 1;
        let (Some(namesz), Some(descsz), Some(note_type)) = (
            slice_u32(data, le, pos),
            slice_u32(data, le, pos + 4),
            slice_u32(data, le, pos + 8),
        ) else {
            break;
        };
        let name_pos = pos + 12;
        let Some(name_end) = name_pos.checked_add(namesz as usize) else {
            break;
        };
        if name_end > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_pos..name_end])
            .trim_end_matches('\0')
            .to_string();
        let desc_pos = align_up(name_end as u64, align) as usize;
        let Some(desc_end) = desc_pos.checked_add(descsz as usize) else {
            break;
        };
        if desc_pos > data.len() || desc_end > data.len() {
            break;
        }
        let desc = &data[desc_pos..desc_end];
        on_note(&name, note_type, desc);
        let next = align_up(desc_end as u64, align) as usize;
        if next <= pos {
            break;
        }
        pos = next;
    }
}

pub(super) fn detect_elf_notes(
    db: &mut Database,
    bytes: &[u8],
    sections: &[Section],
    r: &Reader<'_>,
    machine: u16,
) {
    let align = if r.is64 { 8u64 } else { 4u64 };
    for sec in sections {
        if sec.shtype != SHT_NOTE && !sec.name.starts_with(".note") {
            continue;
        }
        if sec.size == 0 {
            continue;
        }
        let Some(data_end) = sec.offset.checked_add(sec.size) else {
            continue;
        };
        let Some(data) = bytes.get(sec.offset as usize..data_end as usize) else {
            continue;
        };
        let le = r.le;
        let is64 = r.is64;
        walk_notes(
            data,
            le,
            align,
            |name: &str, note_type: u32, desc: &[u8]| {
                match (name, note_type) {
                    ("GNU", NT_GNU_BUILD_ID) => {
                        if !desc.is_empty() && desc.len() <= 256 {
                            let hex: String = desc.iter().map(|b| format!("{b:02x}")).collect();
                            push_load_message(db, format!("[build-id] {hex}"));
                        }
                    }
                    ("GNU", NT_GNU_ABI_TAG) => {
                        if desc.len() >= 8 {
                            let words: Vec<u32> = (0..desc.len() / 4)
                                .take(4)
                                .filter_map(|i| slice_u32(desc, le, i * 4))
                                .collect();
                            if words.len() >= 2 {
                                let version = if words.len() >= 4 {
                                    format!("{}.{}.{}", words[1], words[2], words[3])
                                } else if words.len() == 3 {
                                    format!("{}.{}", words[1], words[2])
                                } else {
                                    words[1].to_string()
                                };
                                // Database has no OS field (only compiler/
                                // assembler/calling_convention), so the ABI
                                // tag goes to load_messages.
                                push_load_message(
                                    db,
                                    format!("[ABI-tag] {} {version}", abi_tag_os_name(words[0])),
                                );
                            }
                        }
                    }
                    ("GNU", NT_GNU_PROPERTY_TYPE_0) => {
                        let parts = decode_gnu_properties(desc, le, is64, machine);
                        if !parts.is_empty() {
                            push_load_message(
                                db,
                                format!("[ELF note] .note.gnu.property: {parts}"),
                            );
                        }
                    }
                    _ => {}
                }
            },
        );
    }
}

fn slice_word(data: &[u8], le: bool, is64: bool, pos: usize) -> Option<u64> {
    if is64 {
        slice_u64(data, le, pos)
    } else {
        slice_u32(data, le, pos).map(u64::from)
    }
}

fn slice_i16(data: &[u8], le: bool, pos: usize) -> Option<i16> {
    let s = data.get(pos..pos + 2)?;
    Some(if le {
        i16::from_le_bytes(s.try_into().ok()?)
    } else {
        i16::from_be_bytes(s.try_into().ok()?)
    })
}

struct CoreFileEntry {
    start: u64,
    end: u64,
    file_offset_pages: u64,
    pathname: String,
}

fn core_path_basename(pathname: &str) -> &str {
    let trimmed = pathname.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    }
}

// Linux elf_prpsinfo (include/linux/elfcore.h): pr_uid/pr_gid/pr_pid are
// 4-byte fields and pr_fname is char[16] at offset 40 (ELF64) or 32
// (ELF32, including the 32-bit compat layout).
fn parse_core_prpsinfo(desc: &[u8], le: bool, is64: bool) -> Option<(String, u32, u32, u32)> {
    let (uid_off, gid_off, pid_off, fname_off) = if is64 {
        (16usize, 20usize, 24usize, 40usize)
    } else {
        (8usize, 12usize, 16usize, 32usize)
    };
    let pid = slice_u32(desc, le, pid_off)?;
    let uid = slice_u32(desc, le, uid_off).unwrap_or(0);
    let gid = slice_u32(desc, le, gid_off).unwrap_or(0);
    let fname_end = fname_off.saturating_add(16).min(desc.len());
    let fname_raw = desc.get(fname_off..fname_end).unwrap_or(&[]);
    let fname_end_at_nul = fname_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(fname_raw.len());
    let fname = bounded_name(
        String::from_utf8_lossy(&fname_raw[..fname_end_at_nul])
            .trim_end()
            .to_string(),
    );
    Some((fname, pid, uid, gid))
}

// Linux elf_prstatus: elf_siginfo (12 bytes) then pr_cursig (short);
// pr_pid follows the two sigmask fields laid out after it.
fn parse_core_prstatus(desc: &[u8], le: bool, is64: bool) -> Option<(i16, u32)> {
    let cursig = slice_i16(desc, le, 12)?;
    let pid = slice_u32(desc, le, if is64 { 32 } else { 24 })?;
    Some((cursig, pid))
}

fn parse_core_file_note(
    desc: &[u8],
    le: bool,
    is64: bool,
    out: &mut Vec<CoreFileEntry>,
) -> Option<(u64, u64)> {
    let word = if is64 { 8usize } else { 4usize };
    let header = word * 2;
    let entry_size = word * 3;
    let count = slice_word(desc, le, is64, 0)?;
    let page_size = slice_word(desc, le, is64, word)?;
    let available = desc.len().saturating_sub(header) / entry_size;
    let parsed = count
        .min(available as u64)
        .min(MAX_CORE_FILE_ENTRIES as u64) as usize;
    // Pathnames start after every declared entry, not only those parsed
    // under the cap.
    let mut path_pos = count
        .checked_mul(entry_size as u64)
        .and_then(|n| n.checked_add(header as u64))
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(usize::MAX);
    for i in 0..parsed {
        let base = header + i * entry_size;
        let start = slice_word(desc, le, is64, base).unwrap_or(0);
        let end = slice_word(desc, le, is64, base + word).unwrap_or(0);
        let file_offset_pages = slice_word(desc, le, is64, base + 2 * word).unwrap_or(0);
        let pathname = if path_pos < desc.len() {
            let rest = &desc[path_pos..];
            let end_at_nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            let name = bounded_name(
                String::from_utf8_lossy(&rest[..end_at_nul])
                    .trim_end_matches('\0')
                    .to_string(),
            );
            path_pos += end_at_nul + 1;
            name
        } else {
            String::new()
        };
        out.push(CoreFileEntry {
            start,
            end,
            file_offset_pages,
            pathname,
        });
    }
    Some((count, page_size))
}

pub(super) fn detect_core_notes(
    db: &mut Database,
    bytes: &[u8],
    r: &Reader<'_>,
    phoff: u64,
    phnum: u64,
    phentsize: u64,
) {
    let class_align = if r.is64 { 8u64 } else { 4u64 };
    let le = r.le;
    let is64 = r.is64;
    let mut prpsinfo: Option<(String, u32, u32, u32)> = None;
    let mut prstatus: Option<(i16, u32)> = None;
    let mut files: Vec<CoreFileEntry> = Vec::new();
    let mut file_note: Option<(u64, u64)> = None;
    for i in 0..phnum {
        let Some(base) = i
            .checked_mul(phentsize)
            .and_then(|step| phoff.checked_add(step))
        else {
            continue;
        };
        let Some(ptype) = r.u32(base) else {
            continue;
        };
        if ptype != PT_NOTE {
            continue;
        }
        let (off, filesz, p_align) = if is64 {
            (
                r.u64(base + 8).unwrap_or(0),
                r.u64(base + 32).unwrap_or(0),
                r.u64(base + 48).unwrap_or(0),
            )
        } else {
            (
                r.u32(base + 4).unwrap_or(0) as u64,
                r.u32(base + 16).unwrap_or(0) as u64,
                r.u32(base + 28).unwrap_or(0) as u64,
            )
        };
        let Some(data_end) = off.checked_add(filesz) else {
            continue;
        };
        let Some(data) = bytes.get(off as usize..data_end as usize) else {
            continue;
        };
        let align = if p_align == 4 || p_align == 8 {
            p_align
        } else {
            class_align
        };
        walk_notes(
            data,
            le,
            align,
            |name: &str, note_type: u32, desc: &[u8]| {
                if name == "GNU" {
                    return;
                }
                match note_type {
                    NT_PRPSINFO if prpsinfo.is_none() => {
                        prpsinfo = parse_core_prpsinfo(desc, le, is64);
                    }
                    NT_PRSTATUS if prstatus.is_none() => {
                        prstatus = parse_core_prstatus(desc, le, is64);
                    }
                    NT_FILE if file_note.is_none() => {
                        file_note = parse_core_file_note(desc, le, is64, &mut files);
                    }
                    NT_X86_XSTATE => {}
                    _ => {}
                }
            },
        );
    }
    if let Some((fname, pid, uid, gid)) = &prpsinfo {
        let process = if fname.is_empty() {
            "(unknown)"
        } else {
            fname.as_str()
        };
        push_load_message(
            db,
            format!("[core] core from process {process} pid {pid} uid {uid} gid {gid}"),
        );
    }
    if let Some((cursig, pid)) = prstatus {
        if cursig != 0 {
            push_load_message(db, format!("[core] stopped by signal {cursig} pid {pid}"));
        }
    }
    if let Some((declared, page_size)) = file_note {
        let declared_note = if declared != files.len() as u64 {
            format!("; note declares {declared}")
        } else {
            String::new()
        };
        push_load_message(
            db,
            format!(
                "[core] {} mapped file(s) (NT_FILE, page size {page_size}){declared_note}",
                files.len()
            ),
        );
        for entry in files.iter().take(MAX_CORE_FILE_MESSAGES) {
            let pathname = if entry.pathname.is_empty() {
                "(unnamed)"
            } else {
                entry.pathname.as_str()
            };
            push_load_message(
                db,
                format!(
                    "[core] mapped file {pathname} {:#x}..{:#x} fileofs {}",
                    entry.start, entry.end, entry.file_offset_pages
                ),
            );
        }
        if files.len() > MAX_CORE_FILE_MESSAGES {
            push_load_message(
                db,
                format!(
                    "[core] +{} more mapped file(s)",
                    files.len() - MAX_CORE_FILE_MESSAGES
                ),
            );
        }
        for seg in db.segments.iter_mut() {
            if seg.data.is_empty() {
                continue;
            }
            let mut matched: Option<&CoreFileEntry> = None;
            let mut ambiguous = false;
            for entry in &files {
                if entry.start <= seg.addr && seg.end() <= entry.end {
                    if matched.is_some() {
                        ambiguous = true;
                        break;
                    }
                    matched = Some(entry);
                }
            }
            if ambiguous {
                continue;
            }
            if let Some(entry) = matched {
                let base = core_path_basename(&entry.pathname);
                if !base.is_empty() {
                    seg.name = base.to_string();
                }
            }
        }
    }
    if prpsinfo.is_none() && prstatus.is_none() && file_note.is_none() {
        push_load_message(
            db,
            "[core] ELF core dump (ET_CORE); no NT_PRPSINFO/NT_PRSTATUS/NT_FILE notes parsed"
                .to_string(),
        );
    }
}

pub(super) fn summarize_tls(
    db: &mut Database,
    sections: &[Section],
    r: &Reader<'_>,
    machine: u16,
    syms: &[Sym],
    sym_by_index: &[Option<usize>],
    tls_segments: Vec<(u64, u64, u64, u64)>,
) {
    if !tls_segments.is_empty() {
        let in_tls_range = |addr: u64| {
            tls_segments
                .iter()
                .any(|&(v, _, m, _)| addr >= v && addr < v.saturating_add(m))
        };
        let mut tls_relocs = 0usize;
        let mut scanned = 0usize;
        'tls_scan: for sec in sections {
            if sec.shtype != SHT_RELA && sec.shtype != SHT_REL {
                continue;
            }
            if !(sec.name.contains("rela.dyn") || sec.name.contains("rel.dyn")) {
                continue;
            }
            let entsize = relocation_entsize(sec, r.is64);
            if entsize == 0 {
                continue;
            }
            for i in 0..(sec.size / entsize) {
                if scanned >= MAX_RELOCATION_ENTRIES {
                    break 'tls_scan;
                }
                scanned += 1;
                let Some(base) = i
                    .checked_mul(entsize)
                    .and_then(|off| sec.offset.checked_add(off))
                else {
                    continue;
                };
                let Some(r_offset) = r.word(base) else {
                    continue;
                };
                let info = if r.is64 {
                    r.u64(base + 8).unwrap_or(0)
                } else {
                    r.u32(base + 4).map(u64::from).unwrap_or(0)
                };
                let r_type = if r.is64 {
                    info & 0xffff_ffff
                } else {
                    info & 0xff
                };
                let mut is_tls_reloc =
                    in_tls_range(r_offset) || (machine == 62 && (16..=23).contains(&r_type));
                if !is_tls_reloc {
                    let symidx = if r.is64 {
                        (info >> 32) as usize
                    } else {
                        (info >> 8) as usize
                    };
                    if let Some(Some(sym_idx)) = sym_by_index.get(symidx) {
                        if let Some(sym) = syms.get(*sym_idx) {
                            is_tls_reloc = in_tls_range(sym.value);
                        }
                    }
                }
                if is_tls_reloc {
                    tls_relocs += 1;
                }
            }
        }
        for &(vaddr, filesz, memsz, align) in &tls_segments {
            let mut msg =
                format!("[ELF] TLS template: {filesz} bytes at {vaddr:#x} (align {align})");
            if memsz > filesz {
                msg.push_str(&format!("; {} bytes zero-filled TLS tail", memsz - filesz));
            }
            if tls_relocs > 0 {
                msg.push_str(&format!("; {tls_relocs} dynamic TLS relocation(s)"));
            }
            push_load_message(db, msg);
        }
    }
}
