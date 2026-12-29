//! Minimal PE loader (PE32/PE32+): sections as segments, exports as
//! functions, imports by name through the IAT, and the CodeView debug
//! directory entry that names the PDB (`RSDS` + GUID + age + path) for
//! `crate::symbols::pdb`.
//!
//! Status: ESTABLISHED

mod compiler;
mod debug;
mod dotnet;
mod exports;
mod headers;
mod imports;
mod loadcfg;
mod resources;
mod tls;

use super::BinaryFormat;
use crate::model::Database;
use headers::{CoffSymbol, PeInfo};
use std::path::PathBuf;

pub struct PeLoader;

impl BinaryFormat for PeLoader {
    fn id(&self) -> &'static str {
        "pe"
    }
    fn name(&self) -> &'static str {
        "PE"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.starts_with(b"MZ")
            && headers::rd32(bytes, 0x3c)
                .is_some_and(|pe| bytes.get(pe as usize..pe as usize + 4) == Some(b"PE\0\0"))
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let headers::ParsedPe { info, segments } = headers::parse_pe(bytes)?;
        let machine = info.machine;
        let (isa, known_arch) = headers::isa_for_machine(machine);
        let arch = if known_arch == "unknown machine" {
            format!("unknown machine 0x{machine:04x}")
        } else {
            known_arch.to_string()
        };
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "PE".to_string());
        let mut db = Database::new(&title, &arch);
        db.path = path;
        db.isa = isa.to_string();
        db.format = self.id().to_string();
        if arch.starts_with("unknown machine") {
            db.load_messages.push(format!(
                "[PE] unknown machine 0x{machine:04x}; decoded as x86-64 (may be wrong)"
            ));
        }
        db.entry = info.image_base + info.entry_rva;
        db.segments.extend(segments);

        let coff_symbols = headers::parse_coff_symbols(bytes, info.coff);
        headers::publish_coff_symbols(&mut db, &coff_symbols, info.image_base);

        imports::apply_imports(&mut db, bytes, &info);
        loadcfg::apply_load_config(&mut db, bytes, &info);

        let isa_dec = crate::isa::by_id(isa).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
        exports::apply_exports(&mut db, bytes, &info, isa_dec.as_ref());
        tls::apply_tls_callbacks(&mut db, bytes, &info, isa_dec.as_ref());

        sweep_entry(&mut db, &info, isa_dec.as_ref(), &coff_symbols);

        resources::apply_authenticode(&mut db, bytes, &info);
        let pe_version_info = resources::apply_resources(&mut db, bytes, &info);
        debug::apply_debug_directory(&mut db, bytes, &info);
        dotnet::apply_clr_header(&mut db, bytes, &info);

        compiler::detect_pe_compiler(&mut db, bytes);
        if let Some(info) = pe_version_info {
            let mut parts: Vec<String> = Vec::new();
            if let Some(v) = &info.company_name {
                parts.push(format!("CompanyName={v}"));
            }
            if let Some(v) = &info.product_name {
                parts.push(format!("Product={v}"));
            }
            if let Some(v) = &info.file_version {
                parts.push(format!("FileVersion={v}"));
            }
            if !parts.is_empty() {
                db.load_messages
                    .push(format!("[PE] version info: {}", parts.join(" ")));
            }
            // Version strings name the vendor/product, not the
            // toolchain: only fill a compiler that detection left
            // unset (Rich/banner evidence above wins). There is no
            // product field on `Database`, so the product name is
            // surfaced in the load message only.
            if db.compiler.is_none() {
                if let Some(company) = info.company_name {
                    db.compiler = Some(company);
                }
            }
        }
        db.calling_convention = Some(headers::pe_calling_convention(machine).to_string());
        Ok(db)
    }
}

fn sweep_entry(
    db: &mut Database,
    info: &PeInfo,
    isa_dec: &dyn crate::isa::Isa,
    coff_symbols: &[CoffSymbol],
) {
    // Entry function for plain executables (no exports): sweep from
    // the entry point when no exported function already starts there.
    let entry_va = db.entry;
    if entry_va != 0 && db.function_index_exact(entry_va).is_none() {
        if let Some(seg) = db
            .segments
            .iter()
            .find(|s| s.executable && s.contains(entry_va))
        {
            let mut bound = seg.end();
            for f in &db.functions {
                if f.addr > entry_va && f.addr < bound {
                    bound = f.addr;
                }
            }
            let want = (bound - entry_va).min(0x8000) as usize;
            if want > 0 {
                let code = db.bytes_at(entry_va, want);
                let mut instructions = isa_dec.sweep(&code, entry_va);
                if let Some(pos) = instructions
                    .iter()
                    .rposition(|i| matches!(i.mnemonic.as_str(), "ret" | "leave"))
                {
                    instructions.truncate(pos + 1);
                }
                if !instructions.is_empty() {
                    let end = instructions
                        .last()
                        .map(|x| x.addr + x.bytes.len() as u64)
                        .unwrap_or(entry_va);
                    // Name from a COFF external symbol at the entry
                    // point when the (optional) COFF table has one.
                    let mut name = "start".to_string();
                    for sym in coff_symbols {
                        if sym.storage_class != 2 {
                            continue;
                        }
                        let mut addrs = vec![sym.value, info.image_base.wrapping_add(sym.value)];
                        if sym.section > 0 && (sym.section as usize) <= info.secs.len() {
                            addrs.push(
                                info.image_base
                                    .wrapping_add(info.secs[(sym.section - 1) as usize].va)
                                    .wrapping_add(sym.value),
                            );
                        }
                        if addrs.iter().any(|a| *a == entry_va) {
                            name = sym.name.clone();
                            break;
                        }
                    }
                    db.functions.push(crate::model::Function {
                        addr: entry_va,
                        end,
                        name,
                        instructions,
                        pseudo: Vec::new(),
                        prototype: String::new(),
                        debug_locals: Vec::new(),
                        library: None,
                    });
                }
            }
        }
    }
}
