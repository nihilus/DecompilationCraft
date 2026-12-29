//! Game Boy / Game Boy Color cartridge ROM loader (.gb/.gbc raw image).
//!
//! Header layout (Pan Docs, "The Cartridge Header",
//! <http://gbdev.io/pandocs/The_Cartridge_Header.html>): entry point at
//! `0x0100`, the fixed 48-byte Nintendo logo bitmap at `0x0104-0x0133`,
//! title at `0x0134-0x0143`, cartridge type at `0x0147`, ROM size code
//! at `0x0148`, RAM size code at `0x0149`, header checksum at `0x014D`
//! and the big-endian global checksum at `0x014E-0x014F`. The boot ROM
//! refuses to run a cartridge whose logo or header checksum is wrong,
//! so [`GbLoader::detect`] requires the logo and [`GbLoader::load`]
//! rejects a header-checksum mismatch. The global checksum is only
//! verified when the header's ROM size matches the file length, and a
//! mismatch there is a warning, not an error (the boot ROM ignores it).
//!
//! Segments follow the CPU memory map: bank 0 (16 KiB, containing the
//! header) fixed at `0x0000-0x3FFF` and bank 1 at the switchable window
//! `0x4000-0x7FFF`. Banks 2.. are not mapped as segments: at runtime an
//! MBC maps one of them into the `0x4000` window, so there is no single
//! address to give them here; the load messages say so.

use super::{BinaryFormat, segment};
use crate::model::{DataString, Database, Function, InstrKind};
use std::path::PathBuf;

/// The fixed Nintendo logo bitmap every GB cartridge carries at
/// `0x0104-0x0133` (Pan Docs dump; the boot ROM compares all 48 bytes).
pub const NINTENDO_LOGO: [u8; 48] = [
    0xCE, 0xED, 0x66, 0x66, 0xCC, 0x0D, 0x00, 0x0B, 0x03, 0x73, 0x00, 0x83, 0x00, 0x0C, 0x00, 0x0D,
    0x00, 0x08, 0x11, 0x1F, 0x88, 0x89, 0x00, 0x0E, 0xDC, 0xCC, 0x6E, 0xE6, 0xDD, 0xDD, 0xD9, 0x99,
    0xBB, 0xBB, 0x67, 0x63, 0x6E, 0x0E, 0xEC, 0xCC, 0xDD, 0xDC, 0x99, 0x9F, 0xBB, 0xB9, 0x33, 0x3E,
];

const HEADER_END: usize = 0x150;
const ENTRY: u64 = 0x0100;
const BANK_SIZE: usize = 0x4000;

/// Cartridge type byte `0x0147` (Pan Docs table). `None` is a code the
/// table does not define.
pub fn cartridge_type(code: u8) -> Option<&'static str> {
    Some(match code {
        0x00 => "ROM ONLY",
        0x01 => "MBC1",
        0x02 => "MBC1+RAM",
        0x03 => "MBC1+RAM+BATTERY",
        0x05 => "MBC2",
        0x06 => "MBC2+BATTERY",
        0x08 => "ROM+RAM",
        0x09 => "ROM+RAM+BATTERY",
        0x0B => "MMM01",
        0x0C => "MMM01+RAM",
        0x0D => "MMM01+RAM+BATTERY",
        0x0F => "MBC3+TIMER+BATTERY",
        0x10 => "MBC3+TIMER+RAM+BATTERY",
        0x11 => "MBC3",
        0x12 => "MBC3+RAM",
        0x13 => "MBC3+RAM+BATTERY",
        0x19 => "MBC5",
        0x1A => "MBC5+RAM",
        0x1B => "MBC5+RAM+BATTERY",
        0x1C => "MBC5+RUMBLE",
        0x1D => "MBC5+RUMBLE+RAM",
        0x1E => "MBC5+RUMBLE+RAM+BATTERY",
        0x20 => "MBC6",
        0x22 => "MBC7+SENSOR+RUMBLE+RAM+BATTERY",
        0xFC => "POCKET CAMERA",
        0xFD => "BANDAI TAMA5",
        0xFE => "HuC3",
        0xFF => "HuC1+RAM+BATTERY",
        _ => return None,
    })
}

/// ROM size code `0x0148` -> bytes: `32 KiB << code` for `0x00-0x08`,
/// plus the three off-table sizes (Pan Docs).
pub fn rom_size_bytes(code: u8) -> Option<usize> {
    Some(match code {
        0x00..=0x08 => 0x8000usize << code,
        0x52 => 72 * BANK_SIZE,
        0x53 => 80 * BANK_SIZE,
        0x54 => 96 * BANK_SIZE,
        _ => return None,
    })
}

/// RAM size code `0x0149` -> external RAM bytes (Pan Docs). `0x01` is
/// unused; other codes are undefined.
pub fn ram_size_bytes(code: u8) -> Option<usize> {
    Some(match code {
        0x00 => 0,
        0x02 => 8 * 1024,
        0x03 => 32 * 1024,
        0x04 => 128 * 1024,
        0x05 => 64 * 1024,
        _ => return None,
    })
}

/// Header checksum over `0x0134..=0x014C`: `x = x - byte - 1` (Pan Docs).
fn header_checksum(bytes: &[u8]) -> u8 {
    let mut x: u8 = 0;
    for &b in &bytes[0x134..=0x14C] {
        x = x.wrapping_sub(b).wrapping_sub(1);
    }
    x
}

/// Global checksum: sum of every ROM byte except `0x014E-0x014F`.
fn global_checksum(bytes: &[u8]) -> u16 {
    bytes
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 0x14E && *i != 0x14F)
        .fold(0u16, |sum, (_, &b)| sum.wrapping_add(b as u16))
}

/// Title at `0x0134-0x0143`, zero-padded. On CGB cartridges the last
/// byte (`0x0143`, `0x80`/`0xC0`) is the CGB flag and the title is the
/// 11 bytes at `0x0134-0x013E`; DMG cartridges use all 16 bytes.
fn rom_title(bytes: &[u8]) -> String {
    let end = if matches!(bytes[0x143], 0x80 | 0xC0) {
        0x13F
    } else {
        0x144
    };
    let raw = String::from_utf8_lossy(&bytes[0x134..end]);
    raw.trim_end_matches('\0').trim_end().to_string()
}

pub struct GbLoader;

impl BinaryFormat for GbLoader {
    fn id(&self) -> &'static str {
        "gb"
    }
    fn name(&self) -> &'static str {
        "Game Boy ROM"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.len() >= HEADER_END && bytes[0x104..0x134] == NINTENDO_LOGO
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if bytes.len() < HEADER_END {
            return Err(format!(
                "file too small for a Game Boy cartridge header ({} bytes, need at least {HEADER_END:#X})",
                bytes.len()
            ));
        }
        if bytes[0x104..0x134] != NINTENDO_LOGO {
            return Err("not a Game Boy ROM: Nintendo logo mismatch at 0x104".to_string());
        }
        let computed = header_checksum(bytes);
        let stored = bytes[0x14D];
        if computed != stored {
            return Err(format!(
                "Game Boy header checksum mismatch at 0x14D: computed 0x{computed:02X}, stored 0x{stored:02X}"
            ));
        }

        let title = rom_title(bytes);
        let file_title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned());
        let db_title = if !title.is_empty() {
            title.clone()
        } else {
            file_title.unwrap_or_else(|| "program.gb".to_string())
        };
        let mut db = Database::new(&db_title, "Sharp SM83 (LR35902)");
        db.path = path;
        db.format = "gb".to_string();
        db.isa = "sm83".to_string();
        db.entry = ENTRY;

        // Bank 0 fixed at 0x0000; bank 1 in the switchable window at
        // 0x4000 (file offset == VA for both). Further banks are only
        // reachable through that window at runtime, so not mapped.
        let bank0_end = bytes.len().min(BANK_SIZE);
        db.segments.push(segment(
            "ROM0",
            0x0000,
            bytes[..bank0_end].to_vec(),
            0,
            true,
            false,
        ));
        if bytes.len() > BANK_SIZE {
            let bank1_end = bytes.len().min(2 * BANK_SIZE);
            db.segments.push(segment(
                "ROM1",
                0x4000,
                bytes[BANK_SIZE..bank1_end].to_vec(),
                BANK_SIZE as u64,
                true,
                false,
            ));
        }
        if !title.is_empty() {
            db.strings.push(DataString {
                addr: 0x134,
                text: title.clone(),
                ..Default::default()
            });
        }

        let cart_code = bytes[0x147];
        let cart_name = match cartridge_type(cart_code) {
            Some(name) => name.to_string(),
            None => format!("unknown (0x{cart_code:02X})"),
        };
        let rom_code = bytes[0x148];
        let expected_size = rom_size_bytes(rom_code);
        let ram_code = bytes[0x149];
        let ram_size = ram_size_bytes(ram_code);
        db.load_messages.push(format!(
            "[GB] \"{}\" cartridge type 0x{cart_code:02X} ({cart_name}), ROM size code 0x{rom_code:02X}, RAM size code 0x{ram_code:02X}{}",
            if title.is_empty() { db_title.as_str() } else { title.as_str() },
            match ram_size {
                Some(0) => " (no external RAM)".to_string(),
                Some(n) => format!(" ({n} bytes external RAM)"),
                None => " (undefined RAM size code)".to_string(),
            }
        ));
        db.load_messages
            .push("[GB] header checksum at 0x14D OK; Nintendo logo at 0x104 OK.".into());
        match expected_size {
            Some(expected) if expected == bytes.len() => {
                let stored_global = u16::from_be_bytes([bytes[0x14E], bytes[0x14F]]);
                let computed_global = global_checksum(bytes);
                if computed_global == stored_global {
                    db.load_messages.push(format!(
                        "[GB] global checksum OK (0x{computed_global:04X})."
                    ));
                } else {
                    db.load_messages.push(format!(
                        "[GB] warning: global checksum mismatch: computed 0x{computed_global:04X}, stored 0x{stored_global:04X} at 0x14E"
                    ));
                }
            }
            Some(expected) => {
                db.load_messages.push(format!(
                    "[GB] warning: ROM size code 0x{rom_code:02X} implies {expected} bytes but file is {} bytes; global checksum not validated",
                    bytes.len()
                ));
            }
            None => {
                db.load_messages.push(format!(
                    "[GB] warning: unknown ROM size code 0x{rom_code:02X}; file is {} bytes; global checksum not validated",
                    bytes.len()
                ));
            }
        }
        let banks = bytes.len() / BANK_SIZE;
        if banks > 2 {
            db.load_messages.push(format!(
                "[GB] ROM has {banks} banks; banks 2.. are reachable only through the switchable window at 0x4000 and are not mapped as segments"
            ));
        }

        // Entry stub at 0x0100: sweep bank 0 from the entry point and
        // stop after the first unconditional jump, which in every real
        // ROM steps over the header (the logo bytes are not code).
        let mut start_insns = crate::isa::sm83::sweep(&bytes[ENTRY as usize..bank0_end], ENTRY);
        if let Some(pos) = start_insns.iter().position(|i| i.kind == InstrKind::Jump) {
            start_insns.truncate(pos + 1);
        }
        let start_end = start_insns
            .last()
            .map(|i| i.addr + i.bytes.len() as u64)
            .unwrap_or(ENTRY);
        let jump_target = start_insns
            .last()
            .filter(|i| i.kind == InstrKind::Jump)
            .and_then(|i| i.target)
            .filter(|&t| t < 0x8000 && t != ENTRY);
        db.functions.push(Function {
            addr: ENTRY,
            end: start_end,
            name: "start".into(),
            instructions: start_insns,
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });
        // The usual `jp $0150` target: sweep its bank to the bank end,
        // truncated after the first ret when only zero padding follows
        // (the same heuristic `formats::discover` uses).
        if let Some(t) = jump_target
            && (t as usize) < bytes.len()
        {
            let t = t as usize;
            let bank_end = (((t / BANK_SIZE) + 1) * BANK_SIZE).min(bytes.len());
            let mut insns = crate::isa::sm83::sweep(&bytes[t..bank_end], t as u64);
            if let Some(pos) = insns.iter().position(|i| i.mnemonic == "ret")
                && insns[pos + 1..]
                    .iter()
                    .all(|i| i.bytes.iter().all(|&b| b == 0x00))
            {
                insns.truncate(pos + 1);
            }
            if let Some(last) = insns.last() {
                db.functions.push(Function {
                    addr: t as u64,
                    end: last.addr + last.bytes.len() as u64,
                    name: "main".into(),
                    instructions: insns,
                    pseudo: Vec::new(),
                    prototype: String::new(),
                    debug_locals: Vec::new(),
                    library: None,
                });
            }
        }
        Ok(db)
    }
}
