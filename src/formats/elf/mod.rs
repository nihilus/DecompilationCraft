//! ELF loader (32/64-bit, either byte order): PT_LOAD segments, section
//! headers, symbol tables (`.symtab` + `.dynsym`), PLT relocations for
//! import addresses, ET_REL relocation sites, `.debug_*` sections kept
//! for `crate::symbols`.
//!
//! Status: ESTABLISHED

mod compiler;
mod dwarf_sections;
mod dynamic;
mod eh;
mod headers;
mod notes;
mod relocs;
mod symbols;

use self::headers::{
    EF_MIPS_ARCH_ASE_M16, EF_MIPS_ARCH_ASE_MDMX, EF_MIPS_ARCH_ASE_MICROMIPS, ET_CORE, Reader,
    STT_TLS,
};
use super::BinaryFormat;
use crate::model::{Database, Function, Import};
use std::path::PathBuf;

pub struct ElfLoader;

impl BinaryFormat for ElfLoader {
    fn id(&self) -> &'static str {
        "elf"
    }
    fn name(&self) -> &'static str {
        "ELF"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.starts_with(b"\x7fELF")
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if bytes.len() < 52 || !bytes.starts_with(b"\x7fELF") {
            return Err("not an ELF file".to_string());
        }
        let is64 = bytes[4] == 2;
        let le = bytes[5] != 2;
        let r = Reader { bytes, is64, le };

        let h = headers::parse_header(&r)?;
        let e_type = h.e_type;
        let machine = h.machine;
        let entry = h.entry;
        let phoff = h.phoff;
        let shoff = h.shoff;
        let phentsize = h.phentsize;
        let phnum = h.phnum;
        let shentsize = h.shentsize;
        let shnum = h.shnum;
        let shstrndx = h.shstrndx;
        let e_flags = h.e_flags;
        let _ = machine;
        let mips_e_flags = if machine == 8 { e_flags } else { 0 };
        let (isa, arch) = headers::machine_isa(machine, is64, le, mips_e_flags);

        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "ELF".to_string());
        let mut db = Database::new(&title, arch);
        db.path = path;
        db.isa = isa.to_string();
        db.format = self.id().to_string();
        db.entry = entry;
        db.elf_abi_flags = Some(e_flags);
        if machine == 8
            && mips_e_flags & EF_MIPS_ARCH_ASE_MDMX != 0
            && mips_e_flags & EF_MIPS_ARCH_ASE_MICROMIPS == 0
            && mips_e_flags & EF_MIPS_ARCH_ASE_M16 == 0
        {
            db.load_messages.push(format!(
                "[MIPS] ASE flags: MDMX (e_flags=0x{mips_e_flags:08x}); decoded as base MIPS"
            ));
        }

        headers::load_segments(&mut db, bytes, &r, phoff, phnum, phentsize);

        let tls_segments =
            notes::process_program_headers(&mut db, bytes, &r, phoff, phnum, phentsize, e_type);

        let sections = headers::parse_sections(&r, shoff, shnum, shentsize, shstrndx);

        dwarf_sections::collect_debug_sections(&mut db, bytes, &sections);

        let (syms, sym_by_index, syms_by_section) =
            symbols::parse_symbols(&mut db, &sections, &r, bytes);

        let plt_section = sections.iter().find(|s| s.name == ".plt");
        let plt_sec_section = sections.iter().find(|s| s.name == ".plt.sec");
        let in_plt = |addr: u64| -> bool {
            [plt_section, plt_sec_section]
                .into_iter()
                .flatten()
                .any(|s| s.size > 0 && addr >= s.addr && addr < s.addr + s.size)
        };

        let plt_addr_by_sym = symbols::plt_addresses(&sections, &r, bytes, &sym_by_index);

        relocs::collect_got_names(&mut db, &sections, &r, bytes, machine, &syms, &sym_by_index);

        // ET_REL relocation sites (and a .rela.dyn count for other
        // types). Runs before imports are built below so an undefined
        // GLOBAL NOTYPE/FUNC symbol reached by a relocation keeps the
        // relocation-site address; the import loop's name dedup then
        // leaves that entry in place.

        relocs::surface_relocations(&mut db, &sections, &r, e_type, &syms_by_section);

        // PT_TLS templates collected from the phdr loop above. The
        // template bytes are initial values; variable names come from
        // STT_TLS symbols (handled in the symtab and import loops).
        // Count dynamic TLS relocations cheaply: x86-64 TLS r_types
        // 16..=23 (DTPMOD64..TPOFF32), a .rela.dyn/.rel.dyn r_offset
        // inside a PT_TLS range, or a referenced dynsym value inside
        // one. Scan is capped like surface_relocations.

        notes::summarize_tls(
            &mut db,
            &sections,
            &r,
            machine,
            &syms,
            &sym_by_index,
            tls_segments,
        );

        // Imports: undefined STT_FUNC dynsyms, plus @plt symbols.
        for (idx, sym) in syms.iter().enumerate() {
            let is_func = sym.info & 0xf == 2;
            let clean = sym.name.trim_end_matches("@plt").to_string();
            if in_plt(sym.value) && sym.value != 0 {
                if !db
                    .imports
                    .iter()
                    .any(|i| i.name == clean && i.addr == Some(sym.value))
                {
                    db.imports.push(Import {
                        name: clean,
                        addr: Some(sym.value),
                    });
                }
                continue;
            }
            if is_func && sym.shndx == 0 && sym.value == 0 && !clean.is_empty() {
                let addr = plt_addr_by_sym.get(&idx).copied();
                if !db.imports.iter().any(|i| i.name == clean) {
                    db.imports.push(Import {
                        name: clean.clone(),
                        addr,
                    });
                }
            }
            // Undefined STT_TLS: an imported thread-local variable.
            // Preserve a nonzero st_value as the import address.
            if sym.info & 0xf == STT_TLS && sym.shndx == 0 && !clean.is_empty() {
                let addr = if sym.value != 0 {
                    Some(sym.value)
                } else {
                    plt_addr_by_sym.get(&idx).copied()
                };
                if !db.imports.iter().any(|i| i.name == clean) {
                    db.imports.push(Import { name: clean, addr });
                }
            }
        }
        db.imports.sort_by(|a, b| a.name.cmp(&b.name));

        // Functions from defined STT_FUNC symbols outside PLT.
        let mut funcs: Vec<(u64, String, u64)> = Vec::new();
        for sym in &syms {
            let is_func = sym.info & 0xf == 2;
            if is_func && sym.shndx != 0 && sym.value != 0 && !in_plt(sym.value) {
                let name = sym.name.trim_end_matches("@plt").to_string();
                funcs.push((sym.value, name, sym.size));
            }
        }
        // Constructors/destructors named only by .preinit_array/
        // .init_array/.fini_array or DT_INIT/DT_FINI/DT_*_ARRAY: add as
        // size-less candidates for the same sweep below. A symbol (or
        // PLT import) already at the address wins, so `_init` from the
        // symtab is never renamed to an array slot name.
        for (addr, name) in
            dynamic::init_function_candidates(&sections, &r, phoff, phnum, phentsize, &db)
        {
            if addr == 0 || addr == u64::MAX || in_plt(addr) {
                continue;
            }
            if funcs.iter().any(|f| f.0 == addr) {
                continue;
            }
            if db.imports.iter().any(|i| i.addr == Some(addr)) {
                continue;
            }
            funcs.push((addr, name, 0));
        }
        // .eh_frame FDE starts with no symtab function: add as sized
        // candidates for the same sweep below, so the functions are in
        // db.functions before finalize's discover() runs.
        let mut eh_frame_seeded: Vec<u64> = Vec::new();
        for (addr, size) in eh::eh_frame_function_candidates(&db, &sections, bytes, is64, le) {
            if addr == 0 || addr == u64::MAX || in_plt(addr) {
                continue;
            }
            if funcs.iter().any(|f| f.0 == addr) {
                continue;
            }
            if db.imports.iter().any(|i| i.addr == Some(addr)) {
                continue;
            }
            eh_frame_seeded.push(addr);
            funcs.push((addr, Database::sub_name(addr), size));
        }
        funcs.sort();
        // PowerPC64 ELFv1 (big-endian): function symbols point at .opd
        // descriptors, whose first word is the real code address.
        if machine == 21 && !le {
            if let Some(opd) = sections.iter().find(|s| s.name == ".opd") {
                for entry in funcs.iter_mut() {
                    if entry.0 >= opd.addr && entry.0 < opd.addr + opd.size {
                        let off = opd.offset + (entry.0 - opd.addr);
                        if let Some(code_addr) = r.u64(off) {
                            if code_addr != 0 {
                                entry.0 = code_addr;
                            }
                        }
                    }
                }
                funcs.sort();
            }
        }
        // Dedupe by address, keeping the longest name/size.
        funcs.dedup_by(|a, b| {
            if a.0 == b.0 {
                if b.1.len() > a.1.len() || b.2 > a.2 {
                    *a = b.clone();
                }
                true
            } else {
                false
            }
        });
        let isa =
            crate::isa::by_id(isa_name(isa)).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
        for (j, (addr, name, size)) in funcs.iter().enumerate() {
            let seg_end = db
                .segments
                .iter()
                .find(|s| s.contains(*addr))
                .map(|s| s.end())
                .unwrap_or(*addr);
            let next = funcs.get(j + 1).map(|f| f.0).unwrap_or(seg_end);
            let mut want = if *size > 0 {
                *size as usize
            } else {
                (next.saturating_sub(*addr)).min(0x10000) as usize
            };
            want = want.min((seg_end.saturating_sub(*addr)) as usize).max(0);
            if want == 0 {
                continue;
            }
            let bytes_at = db.bytes_at(*addr, want);
            let instructions = isa.sweep(&bytes_at, *addr);
            if instructions.is_empty() {
                continue;
            }
            let end = instructions
                .last()
                .map(|i| i.addr + i.bytes.len() as u64)
                .unwrap_or(*addr);
            db.functions.push(Function {
                addr: *addr,
                end,
                name: name.clone(),
                instructions,
                pseudo: Vec::new(),
                prototype: String::new(),
                debug_locals: Vec::new(),
                library: None,
            });
        }
        let seeded_from_eh_frame = eh_frame_seeded
            .iter()
            .filter(|addr| db.functions.iter().any(|f| f.addr == **addr))
            .count();
        if seeded_from_eh_frame > 0 {
            push_load_message(
                &mut db,
                format!("[ELF] {seeded_from_eh_frame} function(s) seeded from .eh_frame FDEs"),
            );
        }
        // Entry function even when the symbol table has none.
        if entry != 0 && db.function_index_exact(entry).is_none() {
            if let Some(seg) = db
                .segments
                .iter()
                .find(|s| s.contains(entry) && s.executable)
            {
                let want = (seg.end() - entry).min(0x8000) as usize;
                let bytes_at = db.bytes_at(entry, want);
                let instructions = isa.sweep(&bytes_at, entry);
                if !instructions.is_empty() {
                    let end = instructions
                        .last()
                        .map(|i| i.addr + i.bytes.len() as u64)
                        .unwrap_or(entry);
                    db.functions.push(Function {
                        addr: entry,
                        end,
                        name: if db.functions.iter().any(|f| f.name == "_start") {
                            Database::sub_name(entry)
                        } else {
                            "_start".to_string()
                        },
                        instructions,
                        pseudo: Vec::new(),
                        prototype: String::new(),
                        debug_locals: Vec::new(),
                        library: None,
                    });
                }
            }
        }
        compiler::detect_compiler_assembler_abi(&mut db, bytes, &sections, &r);
        eh::detect_cpp_exception_handling(&mut db, bytes, &sections, &syms);
        notes::detect_elf_notes(&mut db, bytes, &sections, &r, machine);
        if e_type == ET_CORE {
            notes::detect_core_notes(&mut db, bytes, &r, phoff, phnum, phentsize);
        }
        symbols::annotate_symbol_versions(&mut db, &sections, &r, &syms, &sym_by_index);
        Ok(db)
    }
}

pub(super) fn bounded_name(s: String) -> String {
    s.chars().take(256).collect()
}

pub(super) fn push_load_message(db: &mut Database, msg: String) {
    if !db.load_messages.contains(&msg) {
        db.load_messages.push(msg);
    }
}

fn isa_name(isa: &str) -> &str {
    isa
}
