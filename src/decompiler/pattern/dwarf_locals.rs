use crate::isa::x86_64::canonical_reg;
use std::collections::HashMap;

use super::parse::is_simple_ident;

/// DWARF local locations parsed from `Function.debug_locals` entries
/// (`name@fbreg-24`, `name@reg5`, `name@breg6+8`): pending fbreg
/// offsets (resolved against the normalized frame base in
/// `prescan`), exact breg slot keys, and canonical register names.
#[derive(Default)]
pub(super) struct DwarfNames {
    pub(super) fbreg: HashMap<i64, String>,
    pub(super) breg_slots: HashMap<String, String>,
    pub(super) regs: HashMap<String, String>,
}

pub(super) fn dwarf_name_ok(s: &str) -> bool {
    is_simple_ident(s)
        && !matches!(
            s,
            "if" | "else"
                | "while"
                | "for"
                | "do"
                | "switch"
                | "return"
                | "sizeof"
                | "goto"
                | "void"
                | "int"
                | "char"
                | "long"
                | "short"
                | "float"
                | "double"
                | "static"
                | "const"
                | "volatile"
                | "struct"
                | "union"
                | "enum"
                | "typedef"
                | "extern"
                | "inline"
                | "signed"
                | "unsigned"
        )
}

/// Canonical register name for a DWARF register number (x86-64 SysV
/// allocation in DWARF5 Table 7.1; the i386 allocation otherwise).
fn dwarf_reg_name(n: u64, isa: &str) -> Option<String> {
    let name = if matches!(isa, "i386" | "i486" | "i586" | "pentium" | "x86") {
        match n {
            0 => "eax".to_string(),
            1 => "ecx".to_string(),
            2 => "edx".to_string(),
            3 => "ebx".to_string(),
            4 => "esp".to_string(),
            5 => "ebp".to_string(),
            6 => "esi".to_string(),
            7 => "edi".to_string(),
            _ => return None,
        }
    } else {
        if let Some(reg) = crate::symbols::dwarf::x86_64_dwarf_reg_name(n) {
            return Some(reg.to_string());
        }
        match n {
            17..=32 => format!("xmm{}", n - 17),
            _ => return None,
        }
    };
    Some(canonical_reg(&name))
}

/// A DWARF variable location resolved either to an exact stack slot
/// key (`"rbp-20"`) or to a canonical entry register (`"rdi"`).
pub(super) enum VarLoc {
    Slot(String),
    Reg(String),
}

pub(super) fn parse_slot_key(key: &str) -> Option<(String, i64)> {
    let idx = key.find(['+', '-'])?;
    let reg = &key[..idx];
    if reg.is_empty() || !reg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    Some((reg.to_string(), key[idx..].parse().ok()?))
}

/// Resolve one decoded DWARF location expression string against the
/// resolved frame base (`DW_AT_frame_base`, e.g. CFA = rbp+16).
pub(super) fn parse_var_location(
    loc: &str,
    isa: &str,
    frame_base: Option<&(String, i64)>,
) -> Option<VarLoc> {
    let mut loc = loc.trim();
    while let Some(p) = loc.find("|piece") {
        loc = &loc[..p];
    }
    let loc = loc.strip_suffix('*').unwrap_or(loc);
    if let Some(rest) = loc.strip_prefix("fbreg") {
        let d = rest.parse::<i64>().ok()?;
        let (reg, off) = frame_base
            .cloned()
            .unwrap_or_else(|| ("rbp".to_string(), 0));
        return Some(VarLoc::Slot(format!("{reg}{:+}", off.saturating_add(d))));
    }
    if let Some(rest) = loc.strip_prefix("breg") {
        let digits: usize = rest
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .map(|c| c.len_utf8())
            .sum();
        if digits == 0 {
            return None;
        }
        let n = rest[..digits].parse::<u64>().ok()?;
        let d = rest[digits..].parse::<i64>().ok()?;
        let canon = dwarf_reg_name(n, isa)?;
        return if canon == "rbp" || canon == "rsp" {
            Some(VarLoc::Slot(format!("{canon}{d:+}")))
        } else {
            Some(VarLoc::Reg(canon))
        };
    }
    if let Some(rest) = loc.strip_prefix("reg") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return Some(VarLoc::Reg(dwarf_reg_name(rest.parse::<u64>().ok()?, isa)?));
        }
    }
    None
}

/// Parse `name@fbreg-24` / `name@reg5` / `name@breg6+8` entries (the
/// form `symbols::apply` stores in `Function.debug_locals`) into
/// seeded slot/register names. Plain names, markers, and locations
/// this lifter cannot model exactly (`addr`, `object`, register
/// arithmetic) are skipped: seeding is exact-match only.
pub(super) fn parse_debug_locals(entries: &[String], isa: &str) -> DwarfNames {
    let mut out = DwarfNames::default();
    for entry in entries {
        let entry = entry.trim();
        if entry.starts_with('[') {
            continue;
        }
        let Some((name, loc)) = entry.split_once('@') else {
            continue;
        };
        let name = name.trim();
        if !dwarf_name_ok(name) {
            continue;
        }
        let mut loc = loc.trim();
        while let Some(p) = loc.find("|piece") {
            loc = &loc[..p];
        }
        let loc = loc.strip_suffix('*').unwrap_or(loc);
        if let Some(rest) = loc.strip_prefix("fbreg") {
            if let Ok(d) = rest.parse::<i64>() {
                out.fbreg.entry(d).or_insert_with(|| name.to_string());
            }
        } else if let Some(rest) = loc.strip_prefix("breg") {
            let digits: usize = rest
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .map(|c| c.len_utf8())
                .sum();
            if digits > 0 {
                if let (Ok(n), Ok(d)) =
                    (rest[..digits].parse::<u64>(), rest[digits..].parse::<i64>())
                {
                    if let Some(base) = dwarf_reg_name(n, isa) {
                        if base == "rbp" || base == "rsp" {
                            out.breg_slots
                                .entry(format!("{base}{d:+}"))
                                .or_insert_with(|| name.to_string());
                        }
                    }
                }
            }
        } else if let Some(rest) = loc.strip_prefix("reg") {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = rest.parse::<u64>() {
                    if let Some(canon) = dwarf_reg_name(n, isa) {
                        out.regs.entry(canon).or_insert_with(|| name.to_string());
                    }
                }
            }
        }
    }
    out
}
