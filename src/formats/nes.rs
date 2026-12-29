//! iNES / NES 2.0 loader: a 16-byte header, an optional 512-byte
//! trainer, then PRG ROM (16 KiB units) and CHR ROM (8 KiB units) for
//! the Ricoh 2A03 (MOS 6502) inside an NES cartridge.
//!
//! Header (nesdev wiki "INES" and "NES 2.0"):
//!   0..4   `NES\x1A`
//!   4      PRG ROM size in 16 KiB units (NES 2.0: low 8 bits)
//!   5      CHR ROM size in 8 KiB units (NES 2.0: low 8 bits)
//!   6      flags6: byte bits 4-7 are mapper bits 0-3; bit 0
//!          mirroring (1 = vertical), bit 1 battery-backed PRG
//!          RAM, bit 2 512-byte trainer before PRG ROM, bit 3
//!          four-screen mirroring
//!   7      flags7: byte bits 4-7 are mapper bits 4-7, VS Unisystem (bit 0),
//!          PlayChoice-10 (bit 1), NES 2.0 indicator (bits 2-3,
//!          `0b10`)
//!   8..16  NES 2.0 only: byte 8 mapper bits 8-11 (low nibble) and
//!          submapper (high nibble), byte 9 PRG/CHR size bits 8-11,
//!          byte 10 PRG RAM / PRG non-volatile RAM sizes, byte 11
//!          CHR RAM / CHR non-volatile RAM sizes (each a shift
//!          count: 0 means 0 bytes, otherwise `64 << shift` bytes),
//!          bytes 12-15 timing/VS/reserved, not interpreted here.
//!
//! Mapper-agnostic memory model (no mapper is emulated; a mapper
//! register could bank any bank into the $8000 window at runtime):
//! - `PRG` at $8000 holds the fixed window: the last 32 KiB (final
//!   two 16 KiB banks) when PRG ROM is at least 32 KiB, or the whole
//!   16 KiB PRG ROM for a single-bank ROM (NROM-16 hardware mirrors
//!   that bank at $C000-$FFFF too; only one copy is materialised at
//!   $8000, and the entry sweep handles the $C000 mirror). The
//!   reset vector at $FFFC lies in this window's tail.
//! - Each earlier 16 KiB bank is `bankN` at the synthetic address
//!   `BANK_BASE + N * 16 KiB` (`BANK_BASE` = 0x10000, outside the
//!   6502's 16-bit space and bank-independent: a bank keeps the same
//!   address whatever window pattern a mapper would use). Legacy
//!   views put every bank at $8000; that would make all bank
//!   segments overlap each other and the PRG window, so $8000 is
//!   used only for the fixed final window above.
//! - `CHR` at $0000 is PPU pattern-table space, not CPU space; it is
//!   a non-executable segment, absent for CHR-RAM cartridges whose
//!   CHR size is 0.
//! - Entry is the u16-le reset vector at $FFFC in the final PRG
//!   bank. One `start` function is swept from there with the
//!   registered `6502` decoder (`crate::isa::by_id`); if that
//!   decoder were not registered, `db.isa` stays `"6502"`, the PRG
//!   is left undecoded rather than mis-decoded as x86, and only
//!   `finalize`'s `for_database` x86 fallback could still sweep
//!   discovered targets as x86.
//!
//! NES 2.0 sizes whose upper nibble is `0xF` use the spec's
//! exponent-multiplier encoding; that form is reported in the load
//! message and the 12-bit upper-bits size is used instead, so such
//! a ROM is not silently decoded correctly. Trailing bytes past
//! PRG+CHR are ignored and reported.
//!
//! Register before `raw::RawLoader` in `formats::loaders()` (snippet
//! handed to the integrator; this file does not edit
//! `formats/mod.rs`):
//!   pub mod nes;
//!   Box::new(nes::InesLoader),

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

pub struct InesLoader;

pub const MAGIC: &[u8; 4] = b"NES\x1A";
pub const HEADER_SIZE: usize = 16;
pub const TRAINER_SIZE: usize = 512;
pub const PRG_UNIT: u64 = 16 * 1024;
pub const CHR_UNIT: u64 = 8 * 1024;
/// CPU base of the fixed PRG window.
const CPU_PRG_BASE: u64 = 0x8000;
/// Synthetic base for banked (non-final) PRG banks `bankN`, just
/// above the 6502's 16-bit space.
pub const BANK_BASE: u64 = 0x1_0000;
/// CHR ROM is PPU pattern space, mapped at $0000-$1FFF.
const CHR_PPU_BASE: u64 = 0x0000;

/// Parsed iNES / NES 2.0 header fields. Sizes are in the header's
/// units (`unit` counts), RAM sizes are decoded bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InesHeader {
    pub nes2: bool,
    pub prg_units: u32,
    pub chr_units: u32,
    pub mapper: u16,
    pub submapper: u8,
    pub vertical_mirroring: bool,
    pub four_screen_mirroring: bool,
    pub battery_backed: bool,
    pub trainer_present: bool,
    pub vs_unisystem: bool,
    pub playchoice10: bool,
    pub prg_ram_bytes: u32,
    pub prg_nv_ram_bytes: u32,
    pub chr_ram_bytes: u32,
    pub chr_nv_ram_bytes: u32,
    /// NES 2.0 upper size nibble was `0xF` (exponent-multiplier
    /// encoding); see the module docs for how that is handled.
    pub prg_size_exponent_multiplier: bool,
    pub chr_size_exponent_multiplier: bool,
}

impl InesHeader {
    /// Length of the PRG ROM data in bytes.
    pub fn prg_len(&self) -> u64 {
        u64::from(self.prg_units) * PRG_UNIT
    }

    /// Length of the CHR ROM data in bytes.
    pub fn chr_len(&self) -> u64 {
        u64::from(self.chr_units) * CHR_UNIT
    }

    /// File offset where PRG ROM starts (header plus trainer).
    pub fn data_offset(&self) -> usize {
        HEADER_SIZE
            + if self.trainer_present {
                TRAINER_SIZE
            } else {
                0
            }
    }
}

/// NES 2.0 RAM size nibble: a shift count, 0 meaning no RAM.
fn nes2_ram_size(shift: u8) -> u32 {
    if shift == 0 { 0 } else { 64u32 << shift }
}

/// Parse the 16-byte iNES / NES 2.0 header. Does not check that the
/// file actually holds the declared PRG/CHR data; `load` does.
pub fn parse_header(bytes: &[u8]) -> Result<InesHeader, String> {
    if bytes.len() < 4 || !bytes.starts_with(MAGIC) {
        return Err("ines: not an iNES file (missing \"NES\\x1A\" magic)".to_string());
    }
    if bytes.len() < HEADER_SIZE {
        return Err(format!(
            "ines: truncated header ({} bytes, need {HEADER_SIZE})",
            bytes.len()
        ));
    }
    let flags6 = bytes[6];
    let flags7 = bytes[7];
    // NES 2.0 indicator: bits 2-3 of flags7 are 0b10.
    let nes2 = flags7 & 0x0C == 0x08;
    let (byte8, byte9, byte10, byte11) = if nes2 {
        (bytes[8], bytes[9], bytes[10], bytes[11])
    } else {
        (0, 0, 0, 0)
    };
    let prg_upper = byte9 & 0x0F;
    let chr_upper = byte9 >> 4;
    Ok(InesHeader {
        nes2,
        prg_units: u32::from(bytes[4]) | if nes2 { u32::from(prg_upper) << 8 } else { 0 },
        chr_units: u32::from(bytes[5]) | if nes2 { u32::from(chr_upper) << 8 } else { 0 },
        // Mapper number: flags6 byte bits 4-7 are its low nibble,
        // flags7 byte bits 4-7 its middle nibble (already at the
        // right shift), NES 2.0 byte8 low nibble its top nibble.
        mapper: u16::from(flags6 >> 4)
            | u16::from(flags7 & 0xF0)
            | if nes2 {
                u16::from(byte8 & 0x0F) << 8
            } else {
                0
            },
        submapper: if nes2 { byte8 >> 4 } else { 0 },
        vertical_mirroring: flags6 & 0x01 != 0,
        battery_backed: flags6 & 0x02 != 0,
        trainer_present: flags6 & 0x04 != 0,
        four_screen_mirroring: flags6 & 0x08 != 0,
        vs_unisystem: flags7 & 0x01 != 0,
        playchoice10: flags7 & 0x02 != 0,
        prg_ram_bytes: if nes2 {
            nes2_ram_size(byte10 & 0x0F)
        } else {
            0
        },
        prg_nv_ram_bytes: if nes2 { nes2_ram_size(byte10 >> 4) } else { 0 },
        chr_ram_bytes: if nes2 {
            nes2_ram_size(byte11 & 0x0F)
        } else {
            0
        },
        chr_nv_ram_bytes: if nes2 { nes2_ram_size(byte11 >> 4) } else { 0 },
        prg_size_exponent_multiplier: nes2 && prg_upper == 0x0F,
        chr_size_exponent_multiplier: nes2 && chr_upper == 0x0F,
    })
}

fn title_of(path: &Option<PathBuf>) -> String {
    path.as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "game.nes".to_string())
}

impl BinaryFormat for InesLoader {
    fn id(&self) -> &'static str {
        "ines"
    }
    fn name(&self) -> &'static str {
        "iNES (NES ROM)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let header = parse_header(bytes)?;
        if header.prg_units == 0 {
            return Err("ines: PRG ROM size 0 in header (need at least 1 x 16 KiB)".to_string());
        }
        let data_offset = header.data_offset() as u64;
        if header.trainer_present && (bytes.len() as u64) < data_offset {
            return Err(format!(
                "ines: truncated trainer (header declares a {TRAINER_SIZE}-byte trainer \
                 at offset {HEADER_SIZE}, file has {} bytes)",
                bytes.len()
            ));
        }
        let prg_len = header.prg_len();
        let chr_len = header.chr_len();
        let prg_end = data_offset + prg_len;
        if (bytes.len() as u64) < prg_end {
            return Err(format!(
                "ines: truncated file: header declares {prg_len} bytes of PRG ROM \
                 at offset {data_offset}, file has {} bytes (need {prg_end})",
                bytes.len()
            ));
        }
        let needed = prg_end + chr_len;
        if (bytes.len() as u64) < needed {
            return Err(format!(
                "ines: truncated file: header declares {prg_len} bytes of PRG ROM \
                 and {chr_len} bytes of CHR ROM, file has {} bytes (need {needed})",
                bytes.len()
            ));
        }
        let prg_start = data_offset as usize;
        let prg = &bytes[prg_start..prg_start + prg_len as usize];

        let title = title_of(&path);
        let mut db = Database::new(&title, "MOS 6502 (NES)");
        db.path = path;
        db.format = self.id().to_string();
        // Keep "6502" even if the decoder is not registered (see the
        // module docs); `finalize` then falls back to x86 for
        // discovered targets, which the load message notes.
        db.isa = "6502".to_string();
        let decoder = crate::isa::by_id("6502");
        if let Some(decoder) = &decoder {
            db.arch = decoder.name().to_string();
        }

        // Fixed PRG window at $8000: last 32 KiB, or all of a
        // single-bank (16 KiB) ROM.
        let window_len = prg.len().min(2 * PRG_UNIT as usize);
        let window_start = prg.len() - window_len;
        let window = &prg[window_start..];
        db.segments.push(segment(
            "PRG",
            CPU_PRG_BASE,
            window.to_vec(),
            (prg_start + window_start) as u64,
            true,
            false,
        ));
        // Earlier banks, each at its synthetic bank-independent
        // address (see the module docs for why not $8000).
        let fixed_banks = window_len / PRG_UNIT as usize;
        let earlier_banks = header.prg_units as usize - fixed_banks;
        for n in 0..earlier_banks {
            let bank = &prg[n * PRG_UNIT as usize..(n + 1) * PRG_UNIT as usize];
            db.segments.push(segment(
                &format!("bank{n}"),
                BANK_BASE + n as u64 * PRG_UNIT,
                bank.to_vec(),
                (prg_start + n * PRG_UNIT as usize) as u64,
                true,
                false,
            ));
        }
        if chr_len > 0 {
            let chr_start = prg_end as usize;
            db.segments.push(segment(
                "CHR",
                CHR_PPU_BASE,
                bytes[chr_start..chr_start + chr_len as usize].to_vec(),
                prg_end,
                false,
                false,
            ));
        }

        // Vectors are the last six bytes of the final PRG bank:
        // NMI $FFFA, RESET $FFFC, IRQ $FFFE, all little-endian.
        let v = prg.len() - 6;
        let vector = |off: usize| u64::from(u16::from_le_bytes([prg[off], prg[off + 1]]));
        let (nmi_vector, reset_vector, irq_vector) = (vector(v), vector(v + 2), vector(v + 4));
        db.entry = reset_vector;

        // Entry sweep, with the single-bank $C000 mirror handled:
        // a 16 KiB ROM's code may be addressed at $C000-$FFFF.
        let entry_off = if db.entry >= CPU_PRG_BASE && db.entry < CPU_PRG_BASE + window.len() as u64
        {
            Some((db.entry - CPU_PRG_BASE) as usize)
        } else if prg_len == PRG_UNIT && (0xC000..0x1_0000).contains(&db.entry) {
            Some((db.entry - 0xC000) as usize)
        } else {
            None
        };
        let mut instructions = Vec::new();
        if let (Some(off), Some(decoder)) = (entry_off, &decoder) {
            instructions = decoder.sweep(&window[off..], db.entry);
        }
        let end = instructions
            .last()
            .map(|i| i.addr + i.bytes.len() as u64)
            .unwrap_or(db.entry);
        db.functions.push(Function {
            addr: db.entry,
            end,
            name: "start".into(),
            instructions,
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });

        let subformat = if header.nes2 { "NES 2.0" } else { "iNES" };
        let mirroring = if header.four_screen_mirroring {
            "four-screen mirroring"
        } else if header.vertical_mirroring {
            "vertical mirroring"
        } else {
            "horizontal mirroring"
        };
        let mut features = vec![mirroring.to_string()];
        if header.battery_backed {
            features.push("battery-backed PRG RAM".to_string());
        }
        if header.trainer_present {
            features.push(format!("{TRAINER_SIZE}-byte trainer (skipped)"));
        }
        if header.vs_unisystem {
            features.push("VS Unisystem".to_string());
        }
        if header.playchoice10 {
            features.push("PlayChoice-10".to_string());
        }
        let submapper_note = if header.nes2 {
            format!(", submapper {}", header.submapper)
        } else {
            String::new()
        };
        db.load_messages.push(format!(
            "[iNES] {subformat} cartridge, mapper {} (0x{:X}){submapper_note}, \
             PRG {} x 16 KiB ({prg_len} bytes), CHR {} x 8 KiB ({chr_len} bytes), {}; \
             entry (reset vector $FFFC) ${reset_vector:04X} \
             (NMI ${nmi_vector:04X}, IRQ ${irq_vector:04X}); \
             PRG window at $8000 holds the last {} KiB, {earlier_banks} earlier \
             bank(s) as bankN at {BANK_BASE:#x}+N*16 KiB, CHR at $0000 (PPU space).",
            header.mapper,
            header.mapper,
            header.prg_units,
            header.chr_units,
            features.join(", "),
            window_len / 1024,
        ));
        if header.nes2
            && (header.prg_ram_bytes != 0
                || header.prg_nv_ram_bytes != 0
                || header.chr_ram_bytes != 0
                || header.chr_nv_ram_bytes != 0)
        {
            db.load_messages.push(format!(
                "[iNES] NES 2.0 RAM sizes: PRG RAM {} bytes, PRG NV RAM {} bytes, \
                 CHR RAM {} bytes, CHR NV RAM {} bytes.",
                header.prg_ram_bytes,
                header.prg_nv_ram_bytes,
                header.chr_ram_bytes,
                header.chr_nv_ram_bytes,
            ));
        }
        if header.prg_size_exponent_multiplier || header.chr_size_exponent_multiplier {
            let which = match (
                header.prg_size_exponent_multiplier,
                header.chr_size_exponent_multiplier,
            ) {
                (true, true) => "PRG and CHR",
                (true, false) => "PRG",
                _ => "CHR",
            };
            db.load_messages.push(format!(
                "[iNES] NES 2.0 exponent-multiplier size encoding (upper nibble 0xF) \
                 present for {which}; not decoded, the 12-bit upper-bits size is used."
            ));
        }
        if entry_off.is_none() {
            db.load_messages.push(format!(
                "[iNES] reset entry ${reset_vector:04X} is outside the PRG window \
                 at $8000; start function left undecoded."
            ));
        }
        if decoder.is_none() {
            db.load_messages.push(
                "[iNES] no 6502 decoder registered (isa::by_id(\"6502\")); PRG left \
                 undecoded instead of mis-decoded as x86."
                    .to_string(),
            );
        }
        let trailing = bytes.len() as u64 - needed;
        if trailing > 0 {
            db.load_messages.push(format!(
                "[iNES] {trailing} trailing byte(s) past PRG+CHR ignored."
            ));
        }
        Ok(db)
    }
}
