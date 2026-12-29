//! Cell SPU subset decoder: fixed 32-bit instructions, big-endian in
//! the native encoding (`le` selects little-endian word order for
//! uniformity with the other decoders).
//!
//! Encoding (binutils `include/opcode/spu-insns.h`, `opcodes/spu-opc.c`
//! and `opcodes/spu-dis.c`,
//! https://gnu.googlesource.com/binutils-gdb/+/master/opcodes/spu-insns.h):
//! the top 11 bits (31-21) carry the opcode; the remaining fields are
//! RT (bits 6-0), RA (13-7), RB (20-14) and RC (27-21). Formats are
//! told apart exactly as binutils' `get_index_for_opcode` does, in
//! this order: RRR (opcode & 0x780), RI18/LBT (& 0x7f0), RI10 (&
//! 0x7f8), RI16 (& 0x7fc), RI8 (& 0x7fe), then the exact RR/RI7
//! opcodes. Registers print as `$0`..`$127`.
//!
//! Branch/load immediates in the RI16 forms are *word*-scaled:
//! relative forms (`br`, `brnz`, ...) sign-extend the 16-bit field
//! at bits 22-7 and multiply by 4 to get a byte displacement from
//! the instruction address. The absolute forms (`bra`, `brasl`,
//! `lqa`, `stqa`) zero-extend the same field and multiply by 4, so
//! the printed byte address is the field value times four - a bare
//! field value is a word address, not a byte address.
//!
//! Covered: the RRR fused ops (`fma`/`fms`/`fnms`/`mpya`, `selb`,
//! `shufb` permute), RI18 `ila`, the RI10 immediate ALU/compare
//! family (`ai`/`ahi`, `andi`/`orhi`/`xori`, `cgti`, `mpyi`, ...),
//! the halt-if-immediate forms, RI10 quadword loads/stores (`lqd`/
//! `stqd`, byte offset = I10*16), the RI8 float-convert forms
//! (`cflts` etc. with binutils' `173-U8` / `155-U8` immediate bias),
//! the RI16 branches and immediate loads (`br`, `brasl`, `brz`,
//! `lqa`/`lqr`/`stqa`/`stqr`, `il`/`ilh`/`ilhu`/`ila`/`iohl`), the
//! RI7 rotate/shift-immediate and generate-control-mask forms, and
//! the RR register-register families (integer arithmetic/logical,
//! compares, shifts, single/double FP arithmetic and fused
//! multiply-adds of the `dfma` kind, channel/SPR moves, `bi`/`bisl`/
//! `biz`/`iret`, `stop`/`lnop`/`nop`/`sync`).
//!
//! Not covered (`.inst` at width 4): the LBT/LBTI branch-hint forms
//! (`hbra`/`hbrr`/`hbr`), the `syscall` assembler pseudo (it shares
//! the `mtspr` encoding), the feature-bit branch suffixes (`bid`,
//! `bisled`, `syncc` is decoded, the `d`/`e`/`p` suffix variants of
//! the indirect branches are not), and the alias mnemonics sharing
//! an opcode with a preferred form (`lr`, `bif`/...). Where binutils
//! lists two operand forms for one opcode (`stop` with/without its
//! immediate, `nop $t`, `iret`, the halt-if forms, `fscrwr`), the
//! form whose extra operand field is not padding is printed when
//! that field is nonzero, else the bare form - e.g. word 5 is
//! `stop 5`, word 0 is `stop`.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct SpuIsa;
//! impl Isa for SpuIsa {
//!     fn id(&self) -> &'static str { "spu" }
//!     fn name(&self) -> &'static str { "Cell SPU" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         spu::sweep(bytes, base, false)
//!     }
//! }
//! // in names(): ("spu", "Cell SPU"), no "(stub)" suffix.
//! ```

use crate::model::{InstrKind, Instruction};

fn reg(n: u32) -> String {
    format!("${}", n & 0x7f)
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

/// RR three-register mnemonic (`RT, RA, RB`) by exact opcode11.
fn rr3(op: u32) -> Option<&'static str> {
    Some(match op {
        0x0c0 => "a",
        0x0c8 => "ah",
        0x040 => "sf",
        0x048 => "sfh",
        0x0c1 => "and",
        0x0c9 => "nand",
        0x041 => "or",
        0x049 => "nor",
        0x241 => "xor",
        0x249 => "eqv",
        0x2c1 => "andc",
        0x2c9 => "orc",
        0x0c2 => "cg",
        0x042 => "bg",
        0x340 => "addx",
        0x341 => "sfx",
        0x342 => "cgx",
        0x343 => "bgx",
        0x240 => "cgt",
        0x248 => "cgth",
        0x250 => "cgtb",
        0x2c0 => "clgt",
        0x2c8 => "clgth",
        0x2d0 => "clgtb",
        0x3c0 => "ceq",
        0x3c8 => "ceqh",
        0x3d0 => "ceqb",
        0x3c2 => "fceq",
        0x3ca => "fcmeq",
        0x2c2 => "fcgt",
        0x2ca => "fcmgt",
        0x053 => "absdb",
        0x0d3 => "avgb",
        0x253 => "sumb",
        0x058 => "rot",
        0x059 => "rotm",
        0x05a => "rotma",
        0x05b => "shl",
        0x05c => "roth",
        0x05d => "rothm",
        0x05e => "rotmah",
        0x05f => "shlh",
        0x2c4 => "fa",
        0x2c5 => "fs",
        0x2c6 => "fm",
        0x2cc => "dfa",
        0x2cd => "dfs",
        0x2ce => "dfm",
        0x3c3 => "dfceq",
        0x3cb => "dfcmeq",
        0x2c3 => "dfcgt",
        0x2cb => "dfcmgt",
        0x3c4 => "mpy",
        0x3c5 => "mpyh",
        0x3c6 => "mpyhh",
        0x3ce => "mpyhhu",
        0x3c7 => "mpys",
        0x3cc => "mpyu",
        0x3d4 => "fi",
        0x346 => "mpyhha",
        0x34e => "mpyhhau",
        0x35c => "dfma",
        0x35d => "dfms",
        0x35e => "dfnms",
        0x35f => "dfnma",
        0x1c4 => "lqx",
        0x144 => "stqx",
        0x1d4 => "cbx",
        0x1d5 => "chx",
        0x1d6 => "cwx",
        0x1d7 => "cdx",
        0x1d8 => "rotqbi",
        0x1d9 => "rotqmbi",
        0x1db => "shlqbi",
        0x1dc => "rotqby",
        0x1dd => "rotqmby",
        0x1df => "shlqby",
        0x1cc => "rotqbybi",
        0x1cd => "rotqmbybi",
        0x1cf => "shlqbybi",
        _ => return None,
    })
}

/// RI10 immediate mnemonic (`RT, RA, I10`) by opcode11 & 0x7f8.
fn ri10_name(key: u32) -> Option<&'static str> {
    Some(match key {
        0x020 => "ori",
        0x028 => "orhi",
        0x030 => "orbi",
        0x060 => "sfi",
        0x068 => "sfhi",
        0x0a0 => "andi",
        0x0a8 => "andhi",
        0x0b0 => "andbi",
        0x0e0 => "ai",
        0x0e8 => "ahi",
        0x220 => "xori",
        0x228 => "xorhi",
        0x230 => "xorbi",
        0x260 => "cgti",
        0x268 => "cgthi",
        0x270 => "cgtbi",
        0x2e0 => "clgti",
        0x2e8 => "clgthi",
        0x2f0 => "clgtbi",
        0x3e0 => "ceqi",
        0x3e8 => "ceqhi",
        0x3f0 => "ceqbi",
        0x3a0 => "mpyi",
        0x3a8 => "mpyui",
        _ => return None,
    })
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let op = word >> 21;
    let rt = word & 0x7f;
    let ra = (word >> 7) & 0x7f;
    let rb = (word >> 14) & 0x7f;
    let rc = (word >> 21) & 0x7f;
    let i10 = sx(((word >> 14) & 0x3ff) as u64, 10);
    let i16 = sx(((word >> 7) & 0xffff) as u64, 16);
    let u16 = ((word >> 7) & 0xffff) as u64;
    let u18 = ((word >> 7) & 0x3ffff) as u64;
    let i7 = sx(((word >> 14) & 0x7f) as u64, 7);
    let u8 = ((word >> 14) & 0xff) as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_be_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    let normal = InstrKind::Normal;
    let three = |name: &str| {
        mk(
            name,
            format!("{}, {}, {}", reg(rt), reg(ra), reg(rb)),
            normal,
            None,
        )
    };

    // RRR: opcode is the top 4 bits; RC is bits 27-21.
    let rrr = match op & 0x780 {
        0x400 => Some("selb"),
        0x580 => Some("shufb"),
        0x600 => Some("mpya"),
        0x680 => Some("fnms"),
        0x700 => Some("fma"),
        0x780 => Some("fms"),
        _ => None,
    };
    if let Some(name) = rrr {
        return mk(
            name,
            format!("{}, {}, {}, {}", reg(rc), reg(ra), reg(rb), reg(rt)),
            normal,
            None,
        );
    }
    // RI18: ila. LBT branch hints (hbra/hbrr) stay undecoded.
    match op & 0x7f0 {
        0x210 => {
            return mk("ila", format!("{}, {u18}", reg(rt)), normal, None);
        }
        0x080 | 0x090 => return None,
        _ => {}
    }
    // RI10: quadword displacement forms, then immediate ALU forms.
    match op & 0x7f8 {
        0x1a0 => {
            return mk(
                "lqd",
                format!("{}, {}({})", reg(rt), i10 * 16, reg(ra)),
                normal,
                None,
            );
        }
        0x120 => {
            return mk(
                "stqd",
                format!("{}, {}({})", reg(rt), i10 * 16, reg(ra)),
                normal,
                None,
            );
        }
        0x278 | 0x2f8 | 0x3f8 => {
            let name = match op & 0x7f8 {
                0x278 => "hgti",
                0x2f8 => "hlgti",
                _ => "heqi",
            };
            return mk(name, format!("{}, {i10}", reg(ra)), normal, None);
        }
        key => {
            if let Some(name) = ri10_name(key) {
                return mk(
                    name,
                    format!("{}, {}, {i10}", reg(rt), reg(ra)),
                    normal,
                    None,
                );
            }
        }
    }
    // RI16: branches, quadword absolute/relative loads, imm loads.
    // Relative byte displacement is I16*4 from addr; absolute byte
    // address is U16*4 (the field counts words, not bytes).
    let rel_target = addr.wrapping_add((i16 * 4) as u64);
    let abs_target = u16 * 4;
    match op & 0x7fc {
        0x190 => {
            return mk(
                "br",
                format!("0x{rel_target:X}"),
                InstrKind::Jump,
                Some(rel_target),
            );
        }
        0x198 => {
            return mk(
                "brsl",
                format!("{}, 0x{rel_target:X}", reg(rt)),
                InstrKind::Call,
                Some(rel_target),
            );
        }
        0x180 => {
            return mk(
                "bra",
                format!("0x{abs_target:X}"),
                InstrKind::Jump,
                Some(abs_target),
            );
        }
        0x188 => {
            return mk(
                "brasl",
                format!("{}, 0x{abs_target:X}", reg(rt)),
                InstrKind::Call,
                Some(abs_target),
            );
        }
        0x100 | 0x108 | 0x110 | 0x118 => {
            let name = match op & 0x7fc {
                0x100 => "brz",
                0x108 => "brnz",
                0x110 => "brhz",
                _ => "brhnz",
            };
            return mk(
                name,
                format!("{}, 0x{rel_target:X}", reg(rt)),
                InstrKind::CondJump,
                Some(rel_target),
            );
        }
        0x184 => {
            return mk(
                "lqa",
                format!("{}, 0x{abs_target:X}", reg(rt)),
                normal,
                None,
            );
        }
        0x19c => {
            return mk(
                "lqr",
                format!("{}, 0x{rel_target:X}", reg(rt)),
                normal,
                None,
            );
        }
        0x104 => {
            return mk(
                "stqa",
                format!("{}, 0x{abs_target:X}", reg(rt)),
                normal,
                None,
            );
        }
        0x11c => {
            return mk(
                "stqr",
                format!("{}, 0x{rel_target:X}", reg(rt)),
                normal,
                None,
            );
        }
        0x194 => {
            return mk("fsmbi", format!("{}, {u16}", reg(rt)), normal, None);
        }
        0x204 => {
            return mk("il", format!("{}, {i16}", reg(rt)), normal, None);
        }
        0x208 => {
            return mk("ilhu", format!("{}, {u16}", reg(rt)), normal, None);
        }
        0x20c => {
            return mk("ilh", format!("{}, {u16}", reg(rt)), normal, None);
        }
        0x304 => {
            return mk("iohl", format!("{}, {u16}", reg(rt)), normal, None);
        }
        _ => {}
    }
    // RI8: float<->int conversions; the bias is binutils' own
    // (173-U8 for cflt*, 155-U8 for csflt/cuflt) from spu-dis.c.
    match op & 0x7fe {
        0x3b0 | 0x3b2 | 0x3b4 | 0x3b6 => {
            let (name, bias) = match op & 0x7fe {
                0x3b0 => ("cflts", 173),
                0x3b2 => ("cfltu", 173),
                0x3b4 => ("csflt", 155),
                _ => ("cuflt", 155),
            };
            return mk(
                name,
                format!("{}, {}, {}", reg(rt), reg(ra), bias - u8),
                normal,
                None,
            );
        }
        _ => {}
    }

    // Exact RR / RI7 opcodes.
    match op {
        0x000 => {
            // stop, with the U14 immediate form when nonzero.
            let u14 = word & 0x3fff;
            let operands = if u14 == 0 {
                String::new()
            } else {
                format!("{u14}")
            };
            return mk("stop", operands, normal, None);
        }
        0x001 => return mk("lnop", String::new(), InstrKind::Nop, None),
        0x002 => {
            // syncc is the feature-bit form (FB 0x40 = bit 20).
            let name = if word >> 20 & 1 == 1 { "syncc" } else { "sync" };
            return mk(name, String::new(), normal, None);
        }
        0x003 => return mk("dsync", String::new(), normal, None),
        0x00c => {
            return mk("mfspr", format!("{}, $sp{}", reg(rt), ra), normal, None);
        }
        0x00d => {
            return mk("rdch", format!("{}, $ch{}", reg(rt), ra), normal, None);
        }
        0x00f => {
            return mk("rchcnt", format!("{}, $ch{}", reg(rt), ra), normal, None);
        }
        0x10c => {
            return mk("mtspr", format!("$sp{}, {}", ra, reg(rt)), normal, None);
        }
        0x10d => {
            return mk("wrch", format!("$ch{}, {}", ra, reg(rt)), normal, None);
        }
        0x140 => return three("stopd"),
        0x201 => {
            // nop; the $RT operand form prints only when RT != 0.
            let operands = if rt == 0 { String::new() } else { reg(rt) };
            return mk("nop", operands, InstrKind::Nop, None);
        }
        0x1a8 => return mk("bi", reg(ra), InstrKind::Jump, None),
        0x1a9 => {
            return mk(
                "bisl",
                format!("{}, {}", reg(rt), reg(ra)),
                InstrKind::Call,
                None,
            );
        }
        0x1aa => {
            let operands = if ra == 0 { String::new() } else { reg(ra) };
            return mk("iret", operands, InstrKind::Ret, None);
        }
        0x1ab => {
            return mk(
                "bisled",
                format!("{}, {}", reg(rt), reg(ra)),
                InstrKind::Call,
                None,
            );
        }
        0x128 | 0x129 | 0x12a | 0x12b => {
            let name = match op {
                0x128 => "biz",
                0x129 => "binz",
                0x12a => "bihz",
                _ => "bihnz",
            };
            return mk(
                name,
                format!("{}, {}", reg(rt), reg(ra)),
                InstrKind::CondJump,
                None,
            );
        }
        0x1f0 => return mk("orx", format!("{}, {}", reg(rt), reg(ra)), normal, None),
        0x1b0 | 0x1b1 | 0x1b2 | 0x1b4 | 0x1b5 | 0x1b6 | 0x1b8 | 0x1b9 => {
            let name = match op {
                0x1b0 => "gb",
                0x1b1 => "gbh",
                0x1b2 => "gbb",
                0x1b4 => "fsm",
                0x1b5 => "fsmh",
                0x1b6 => "fsmb",
                0x1b8 => "frest",
                _ => "frsqest",
            };
            return mk(name, format!("{}, {}", reg(rt), reg(ra)), normal, None);
        }
        0x398 => return mk("fscrrd", reg(rt), normal, None),
        0x3b8 => {
            return mk("fesd", format!("{}, {}", reg(rt), reg(ra)), normal, None);
        }
        0x3b9 => {
            return mk("frds", format!("{}, {}", reg(rt), reg(ra)), normal, None);
        }
        0x3ba => {
            return mk("fscrwr", reg(ra), normal, None);
        }
        0x2a5 | 0x2b4 | 0x2b6 | 0x2ae | 0x2a6 => {
            let name = match op {
                0x2a5 => "clz",
                0x2b4 => "cntb",
                0x2b6 => "xsbh",
                0x2ae => "xshw",
                _ => "xswd",
            };
            return mk(name, format!("{}, {}", reg(rt), reg(ra)), normal, None);
        }
        0x258 | 0x2d8 | 0x3d8 => {
            // Halt-if forms print RA,RB in binutils' second entry.
            let name = match op {
                0x258 => "hgt",
                0x2d8 => "hlgt",
                _ => "heq",
            };
            return mk(name, format!("{}, {}", reg(ra), reg(rb)), normal, None);
        }
        // RI7 rotate/shift immediate forms: RT, RA, signed I7.
        0x078 | 0x079 | 0x07a | 0x07b | 0x07c | 0x07d | 0x07e | 0x07f => {
            let name = match op {
                0x078 => "roti",
                0x079 => "rotmi",
                0x07a => "rotmai",
                0x07b => "shli",
                0x07c => "rothi",
                0x07d => "rothmi",
                0x07e => "rotmahi",
                _ => "shlhi",
            };
            return mk(
                name,
                format!("{}, {}, {i7}", reg(rt), reg(ra)),
                normal,
                None,
            );
        }
        // RI7 generate-control-mask forms: RT, I7(RA), I7 signed raw.
        0x1f4 | 0x1f5 | 0x1f6 | 0x1f7 => {
            let name = match op {
                0x1f4 => "cbd",
                0x1f5 => "chd",
                0x1f6 => "cwd",
                _ => "cdd",
            };
            return mk(
                name,
                format!("{}, {}({})", reg(rt), i7, reg(ra)),
                normal,
                None,
            );
        }
        // RI7 quadword rotate/shift immediate forms.
        0x1f8 | 0x1f9 | 0x1fb | 0x1fc | 0x1fd | 0x1ff => {
            let name = match op {
                0x1f8 => "rotqbii",
                0x1f9 => "rotqmbii",
                0x1fb => "shlqbii",
                0x1fc => "rotqbyi",
                0x1fd => "rotqmbyi",
                _ => "shlqbyi",
            };
            return mk(
                name,
                format!("{}, {}, {i7}", reg(rt), reg(ra)),
                normal,
                None,
            );
        }
        0x3bf => {
            return mk(
                "dftsv",
                format!("{}, {}, {i7}", reg(rt), reg(ra)),
                normal,
                None,
            );
        }
        _ => match rr3(op) {
            Some(name) => three(name),
            None => None,
        },
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let word = if le {
            u32::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base.wrapping_add(off as u64);
        match decode_word(word, addr) {
            Some(mut ins) => {
                ins.bytes = chunk.to_vec();
                out.push(ins);
            }
            None => {
                let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            }
        }
        off += 4;
    }
    out
}
