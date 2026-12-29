//! Subset Ubicom IP2000 (IP2K) decoder (binutils `cpu/ip2k.cpu` +
//! `ip2k_cgen_insn_table` in `opcodes/ip2k-opc.c`).
//!
//! Contrary to the "32-bit VLIW" shorthand: ip2k.cpu defines
//! `(base-insn-bitsize 16)` and every row of the binutils table is
//! a 16-bit instruction (CGEN masks above are all within the low
//! halfword). There is no instruction pairing in the encoding --
//! each halfword is one instruction, listed separately here.
//! (`loadl`/`loadh` with an address operand in the assembler are
//! assembled to the 8-bit literal forms below; the table's
//! `addr16l`/`addr16h` rows share the same 0x71/0x70 opcodes.)
//!
//! Fields: jmp/call absolute target bits12-0 <<1 (f-addr16cjp,
//! ABS-ADDR: printed `$00002` style, target is absolute, not
//! PC-relative -- the same bytes at different addresses in
//! allinsn.d give the same `$` target); bit ops: bit number
//! bits11-9, file register bits7-0 (SFR keyword names from
//! ip2k.cpu `register-names`, else `$xx`); lit8 forms: bits7-0;
//! FR/W forms: opcode bits15-9 (mask FE00) selecting mnemonic and
//! operand direction, file register bits7-0.
//!
//! Coverage: all 92 table rows -- jmp/call, `sb`/`snb`/`setb`/`clrb`,
//! the lit8 group (`xor`/`and`/`or`/`mov`/`add`/`sub`/`cmp`/`retw`/
//! `cse`/`csne`/`push`/`muls`/`mulu`/`loadl`/`loadh` with W or
//! immediate), the FR/W group (add/sub/xor/and/or/cmp/mov/inc/dec/
//! rl/rr/swap/not/test/clr/push/pop/cse/csne/incsz/decsz/incsnz/
//! decsnz/addc/subc/muls/mulu), `speed`, the low control words
//! (`nop`/`break`/`retnp`/`ferase`/`cwdt`/`breakx`/`int`/`ret`/
//! `reti`/`page`/`iread`/`iwrite`/`fread`/`fwrite`/`ireadi`/
//! `iwritei`/`system`), and the exact skip words
//! (`sc`/`snc`/`sz`/`snz`/`skip`). Unassigned holes (e.g. 0x5200,
//! 0x5600, 0x7500 in the lit8 group, 0x001E-0x00FD outside the
//! listed control words) sweep as `.inst` halfwords.
//!
//! Anomaly noted: `page` operand -- ip2k.cpu field f-page3 is
//! bits2-0, but the gas testsuite allinsn.d shows every
//! `page N` assembling to bytes `00 10` and disassembling as
//! `page $00000` (the assembler does not encode the operand);
//! we list the raw 3-bit field value from the bytes that are
//! there.

use crate::model::{InstrKind, Instruction};

fn sfr(n: u32) -> String {
    match n & 0xFF {
        0x02 => "ADDRSEL",
        0x03 => "ADDRX",
        0x04 => "IPH",
        0x05 => "IPL",
        0x06 => "SPH",
        0x07 => "SPL",
        0x08 => "PCH",
        0x09 => "PCL",
        0x0A => "WREG",
        0x0B => "STATUS",
        0x0C => "DPH",
        0x0D => "DPL",
        0x0E => "SPDREG",
        0x0F => "MULH",
        0x10 => "ADDRH",
        0x11 => "ADDRL",
        0x12 => "DATAH",
        0x13 => "DATAL",
        0x14 => "INTVECH",
        0x15 => "INTVECL",
        0x16 => "INTSPD",
        0x17 => "INTF",
        0x18 => "INTE",
        0x19 => "INTED",
        0x1A => "FCFG",
        0x1B => "TCTRL",
        0x1C => "XCFG",
        0x1D => "EMCFG",
        0x1E => "IPCH",
        0x1F => "IPCL",
        0x20 => "RAIN",
        0x21 => "RAOUT",
        0x22 => "RADIR",
        0x23 => "LFSRH",
        0x24 => "RBIN",
        0x25 => "RBOUT",
        0x26 => "RBDIR",
        0x27 => "LFSRL",
        0x28 => "RCIN",
        0x29 => "RCOUT",
        0x2A => "RCDIR",
        0x2B => "LFSRA",
        0x2C => "RDIN",
        0x2D => "RDOUT",
        0x2E => "RDDIR",
        0x30 => "REIN",
        0x31 => "REOUT",
        0x32 => "REDIR",
        0x34 => "RFIN",
        0x35 => "RFOUT",
        0x36 => "RFDIR",
        0x39 => "RGOUT",
        0x3A => "RGDIR",
        0x40 => "RTTMR",
        0x41 => "RTCFG",
        0x42 => "T0TMR",
        0x43 => "T0CFG",
        0x44 => "T1CNTH",
        0x45 => "T1CNTL",
        0x46 => "T1CAP1H",
        0x47 => "T1CAP1L",
        0x48 => "T1CAP2H",
        0x49 => "T1CAP2L",
        0x4A => "T1CMP1H",
        0x4B => "T1CMP1L",
        0x4C => "T1CFG1H",
        0x4D => "T1CFG1L",
        0x4E => "T1CFG2H",
        0x4F => "T1CFG2L",
        0x50 => "ADCH",
        0x51 => "ADCL",
        0x52 => "ADCCFG",
        0x53 => "ADCTMR",
        0x54 => "T2CNTH",
        0x55 => "T2CNTL",
        0x56 => "T2CAP1H",
        0x57 => "T2CAP1L",
        0x58 => "T2CAP2H",
        0x59 => "T2CAP2L",
        0x5A => "T2CMP1H",
        0x5B => "T2CMP1L",
        0x5C => "T2CFG1H",
        0x5D => "T2CFG1L",
        0x5E => "T2CFG2H",
        0x5F => "T2CFG2L",
        0x60 => "S1TMRH",
        0x61 => "S1TMRL",
        0x62 => "S1TBUFH",
        0x63 => "S1TBUFL",
        0x64 => "S1TCFG",
        0x65 => "S1RCNT",
        0x66 => "S1RBUFH",
        0x67 => "S1RBUFL",
        0x68 => "S1RCFG",
        0x69 => "S1RSYNC",
        0x6A => "S1INTF",
        0x6B => "S1INTE",
        0x6C => "S1MODE",
        0x6D => "S1SMASK",
        0x6E => "PSPCFG",
        0x6F => "CMPCFG",
        0x70 => "S2TMRH",
        0x71 => "S2TMRL",
        0x72 => "S2TBUFH",
        0x73 => "S2TBUFL",
        0x74 => "S2TCFG",
        0x75 => "S2RCNT",
        0x76 => "S2RBUFH",
        0x77 => "S2RBUFL",
        0x78 => "S2RCFG",
        0x79 => "S2RSYNC",
        0x7A => "S2INTF",
        0x7B => "S2INTE",
        0x7C => "S2MODE",
        0x7D => "S2SMASK",
        0x7E => "CALLH",
        0x7F => "CALLL",
        _ => return format!("${:02X}", n & 0xFF),
    }
    .to_string()
}

pub fn decode(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    // Exact low control words and skip words.
    let exact = match word {
        0x0000 => Some(("nop", InstrKind::Nop)),
        0x0001 => Some(("break", InstrKind::Normal)),
        0x0002 => Some(("retnp", InstrKind::Ret)),
        0x0003 => Some(("ferase", InstrKind::Normal)),
        0x0004 => Some(("cwdt", InstrKind::Normal)),
        0x0005 => Some(("breakx", InstrKind::Normal)),
        0x0006 => Some(("int", InstrKind::Normal)),
        0x0007 => Some(("ret", InstrKind::Ret)),
        0x0018 => Some(("iwrite", InstrKind::Normal)),
        0x0019 => Some(("iread", InstrKind::Normal)),
        0x001A => Some(("fwrite", InstrKind::Normal)),
        0x001B => Some(("fread", InstrKind::Normal)),
        0x001C => Some(("iwritei", InstrKind::Normal)),
        0x001D => Some(("ireadi", InstrKind::Normal)),
        0x00FF => Some(("system", InstrKind::Normal)),
        0xB00B => Some(("sc", InstrKind::Normal)),
        0xA00B => Some(("snc", InstrKind::Normal)),
        0xB40B => Some(("sz", InstrKind::Normal)),
        0xA40B => Some(("snz", InstrKind::Normal)),
        0xA009 => Some(("skip", InstrKind::Normal)),
        0xB009 => Some(("skip", InstrKind::Normal)),
        _ => None,
    };
    if let Some((name, kind)) = exact {
        return mk(name, String::new(), kind, None);
    }
    if word & 0xFFF8 == 0x0008 {
        return mk("reti", format!("#${:X}", word & 7), InstrKind::Ret, None);
    }
    if word & 0xFFF8 == 0x0010 {
        return mk("page", format!("#${:X}", word & 7), InstrKind::Normal, None);
    }
    if word & 0xFF00 == 0x0100 {
        return mk(
            "speed",
            format!("#${:02X}", word & 0xFF),
            InstrKind::Normal,
            None,
        );
    }
    // jmp/call: bits15-13 = 111/110, absolute byte target.
    if word & 0xE000 == 0xE000 || word & 0xE000 == 0xC000 {
        let target = u64::from(word & 0x1FFF) * 2;
        let (name, kind) = if word & 0xE000 == 0xE000 {
            ("jmp", InstrKind::Jump)
        } else {
            ("call", InstrKind::Call)
        };
        return mk(name, format!("${target:05X}"), kind, Some(target));
    }
    // Bit operations on file registers.
    let bitop = match word & 0xF000 {
        0xB000 => Some("sb"),
        0xA000 => Some("snb"),
        0x9000 => Some("setb"),
        0x8000 => Some("clrb"),
        _ => None,
    };
    if let Some(name) = bitop {
        return mk(
            name,
            format!("{}, {}", sfr(word & 0xFF), (word >> 9) & 7),
            InstrKind::Normal,
            None,
        );
    }
    // lit8 group (high byte 0x70-0x7F).
    let lit = match word & 0xFF00 {
        0x7F00 => Some(("xor", true)),
        0x7E00 => Some(("and", true)),
        0x7D00 => Some(("or", true)),
        0x7C00 => Some(("mov", true)),
        0x7B00 => Some(("add", true)),
        0x7A00 => Some(("sub", true)),
        0x7900 => Some(("cmp", true)),
        0x7800 => Some(("retw", false)),
        0x7700 => Some(("cse", true)),
        0x7600 => Some(("csne", true)),
        0x7400 => Some(("push", false)),
        0x7300 => Some(("muls", true)),
        0x7200 => Some(("mulu", true)),
        0x7100 => Some(("loadl", false)),
        0x7000 => Some(("loadh", false)),
        _ => None,
    };
    if let Some((name, with_w)) = lit {
        let kind = if name == "retw" {
            InstrKind::Ret
        } else {
            InstrKind::Normal
        };
        let ops = if with_w {
            format!("W,#${:02X}", word & 0xFF)
        } else {
            format!("#${:02X}", word & 0xFF)
        };
        return mk(name, ops, kind, None);
    }
    // FR/W group (mask FE00): (mnemonic, form) where form is
    // 0 = "W,fr", 1 = "fr,W", 2 = "fr" alone.
    let fr = match word & 0xFE00 {
        0x5E00 => Some(("addc", 1)),
        0x5C00 => Some(("addc", 0)),
        0x5A00 => Some(("incsnz", 2)),
        0x5800 => Some(("incsnz", 0)),
        0x5400 => Some(("muls", 0)),
        0x5000 => Some(("mulu", 0)),
        0x4E00 => Some(("decsnz", 2)),
        0x4C00 => Some(("decsnz", 0)),
        0x4800 => Some(("subc", 0)),
        0x4A00 => Some(("subc", 1)),
        0x4600 => Some(("pop", 2)),
        0x4400 => Some(("push", 2)),
        0x4200 => Some(("cse", 0)),
        0x4000 => Some(("csne", 0)),
        0x3E00 => Some(("incsz", 2)),
        0x3C00 => Some(("incsz", 0)),
        0x3A00 => Some(("swap", 2)),
        0x3800 => Some(("swap", 0)),
        0x3600 => Some(("rl", 2)),
        0x3400 => Some(("rl", 0)),
        0x3200 => Some(("rr", 2)),
        0x3000 => Some(("rr", 0)),
        0x2E00 => Some(("decsz", 2)),
        0x2C00 => Some(("decsz", 0)),
        0x2A00 => Some(("inc", 2)),
        0x2800 => Some(("inc", 0)),
        0x2600 => Some(("not", 2)),
        0x2400 => Some(("not", 0)),
        0x2200 => Some(("test", 2)),
        0x2000 => Some(("mov", 0)),
        0x0200 => Some(("mov", 1)),
        0x1E00 => Some(("add", 1)),
        0x1C00 => Some(("add", 0)),
        0x1A00 => Some(("xor", 1)),
        0x1800 => Some(("xor", 0)),
        0x1600 => Some(("and", 1)),
        0x1400 => Some(("and", 0)),
        0x1200 => Some(("or", 1)),
        0x1000 => Some(("or", 0)),
        0x0E00 => Some(("dec", 2)),
        0x0C00 => Some(("dec", 0)),
        0x0A00 => Some(("sub", 1)),
        0x0800 => Some(("sub", 0)),
        0x0600 => Some(("clr", 2)),
        0x0400 => Some(("cmp", 0)),
        _ => None,
    };
    if let Some((name, form)) = fr {
        let f = sfr(word & 0xFF);
        let ops = match form {
            0 => format!("W,{f}"),
            1 => format!("{f},W"),
            _ => f,
        };
        return mk(name, ops, InstrKind::Normal, None);
    }
    None
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        if off + 2 > bytes.len() {
            out.push(Instruction::new(
                addr,
                bytes[off..].to_vec(),
                ".inst",
                &bytes[off..]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<String>(),
            ));
            break;
        }
        let chunk = &bytes[off..off + 2];
        let word = u32::from(if le {
            u16::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u16::from_be_bytes(chunk.try_into().unwrap())
        });
        match decode(word, addr, chunk) {
            Some(ins) => out.push(ins),
            None => out.push(Instruction::new(
                addr,
                chunk.to_vec(),
                ".inst",
                &format!("0x{word:04X}"),
            )),
        }
        off += 2;
    }
    out
}
