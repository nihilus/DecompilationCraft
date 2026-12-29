//! Mitsubishi D10V subset decoder: 16-bit halfwords in a linear sweep.
//!
//! Sources (binutils-gdb, checked before writing):
//! - `opcodes/d10v-opc.c`: the opcode/mask table and the operand table
//!   (`{bits, shift, flags}`), transcribed below for the SHORT forms in
//!   binutils order (order matters where masks intersect, e.g. `sac`
//!   before `rac`, noted in that file).
//! - `opcodes/d10v-dis.c`: `print_operand` (register fields RDST bits
//!   8..5, RSRC bits 4..1, accumulators at bits 8/4/0, signed fields,
//!   addresses sign-extended then scaled by 4) and `dis_2_short`
//!   (two 15-bit sub-instructions per fetch word, order marks
//!   `||`/`->`/`<-`).
//! - `include/opcode/d10v.h`: format codes FM00/FM01/FM10/FM11 and
//!   SHORT_2/SHORT_B/LONG_L/LONG_B/LONG_R.
//!
//! Hardware vs. this listing: a real D10V fetch word is 32 bits -
//! two 15-bit parallel sub-instructions under FM00/FM01/FM10, or one
//! 30-bit LONG instruction under FM11 - and the pair executes
//! simultaneously. Per the project listing convention for this ISA,
//! this sweep instead treats the stream as 16-bit halfwords and
//! decodes each halfword's low 15 bits as its own `Instruction`;
//! bit 15 of a halfword is ignored (the binutils masks are 15-bit),
//! pairing/order is not represented, and a branch target is based at
//! its halfword address (binutils bases it at the containing word).
//! LONG_* forms (FM11: `add3`, `ld` long, `bra.l`, ...) are not
//! decoded here; streams using them may therefore list spurious
//! short decodes for their halves. That is the documented cost of
//! the halfword listing, not a claim about the hardware encoding.
//!
//! Corrections to the guessed op list: the binutils table has no
//! push/pop and no plain `ret`/`bra` mnemonics - stack traffic is
//! `ld`/`st` with @reg+/@reg-/ @-sp, returns are `rte`/`rtd`, calls
//! are `bl.s`/`jl`, and the short forms carry `.s` suffixes.
//! Anything outside the SHORT subset is `.inst` at 2-byte width.

use crate::model::{InstrKind, Instruction, fmt_imm};

#[derive(Clone, Copy)]
enum Fmt {
    NoneOps,
    ROnly,
    AOnly,
    RR,
    ARs,
    AAs,
    RAs,
    RsA,
    R2R,
    A2A,
    RsOnly,
    RImmU,
    RImmShift,
    AImmShift,
    RImmS,
    R2ImmS,
    R2ImmU,
    Ld0,
    LdPlus,
    LdMinus,
    St0,
    StPlus,
    StMinus,
    StAtMinusSp,
    Mac,
    RCs,
    RsCd,
    Rac,
    RacA,
    CpFgC,
    CpFgF,
    Branch,
    TrapImm,
}

struct Op {
    name: &'static str,
    opcode: u16,
    mask: u16,
    fmt: Fmt,
}

// SHORT_2/SHORT_B entries from d10v-opc.c, in binutils order.
const OPS: &[Op] = &[
    Op {
        name: "abs",
        opcode: 0x4607,
        mask: 0x7E1F,
        fmt: Fmt::ROnly,
    },
    Op {
        name: "abs",
        opcode: 0x5607,
        mask: 0x7EFF,
        fmt: Fmt::AOnly,
    },
    Op {
        name: "add",
        opcode: 0x0200,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "add",
        opcode: 0x1201,
        mask: 0x7EE3,
        fmt: Fmt::ARs,
    },
    Op {
        name: "add",
        opcode: 0x1203,
        mask: 0x7EEF,
        fmt: Fmt::AAs,
    },
    Op {
        name: "add2w",
        opcode: 0x1200,
        mask: 0x7E23,
        fmt: Fmt::RR,
    },
    Op {
        name: "addi",
        opcode: 0x0201,
        mask: 0x7E01,
        fmt: Fmt::RImmShift,
    },
    Op {
        name: "and",
        opcode: 0x0C00,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "bclri",
        opcode: 0x0C01,
        mask: 0x7E01,
        fmt: Fmt::RImmU,
    },
    Op {
        name: "bl.s",
        opcode: 0x4900,
        mask: 0x7F00,
        fmt: Fmt::Branch,
    },
    Op {
        name: "bnoti",
        opcode: 0x0A01,
        mask: 0x7E01,
        fmt: Fmt::RImmU,
    },
    Op {
        name: "bra.s",
        opcode: 0x4800,
        mask: 0x7F00,
        fmt: Fmt::Branch,
    },
    Op {
        name: "brf0f.s",
        opcode: 0x4A00,
        mask: 0x7F00,
        fmt: Fmt::Branch,
    },
    Op {
        name: "brf0t.s",
        opcode: 0x4B00,
        mask: 0x7F00,
        fmt: Fmt::Branch,
    },
    Op {
        name: "bseti",
        opcode: 0x0801,
        mask: 0x7E01,
        fmt: Fmt::RImmU,
    },
    Op {
        name: "btsti",
        opcode: 0x0E01,
        mask: 0x7E01,
        fmt: Fmt::R2ImmU,
    },
    Op {
        name: "clrac",
        opcode: 0x5601,
        mask: 0x7EFF,
        fmt: Fmt::AOnly,
    },
    Op {
        name: "cmp",
        opcode: 0x0600,
        mask: 0x7E01,
        fmt: Fmt::R2R,
    },
    Op {
        name: "cmp",
        opcode: 0x1603,
        mask: 0x7EEF,
        fmt: Fmt::A2A,
    },
    Op {
        name: "cmpeq",
        opcode: 0x0400,
        mask: 0x7E01,
        fmt: Fmt::R2R,
    },
    Op {
        name: "cmpeq",
        opcode: 0x1403,
        mask: 0x7EEF,
        fmt: Fmt::A2A,
    },
    Op {
        name: "cmpeqi.s",
        opcode: 0x0401,
        mask: 0x7E01,
        fmt: Fmt::R2ImmS,
    },
    Op {
        name: "cmpi.s",
        opcode: 0x0601,
        mask: 0x7E01,
        fmt: Fmt::R2ImmS,
    },
    Op {
        name: "cmpu",
        opcode: 0x4600,
        mask: 0x7E01,
        fmt: Fmt::R2R,
    },
    Op {
        name: "cpfg",
        opcode: 0x4E0F,
        mask: 0x7FDF,
        fmt: Fmt::CpFgC,
    },
    Op {
        name: "cpfg",
        opcode: 0x4E09,
        mask: 0x7FD9,
        fmt: Fmt::CpFgF,
    },
    Op {
        name: "dbt",
        opcode: 0x5F20,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "exef0f",
        opcode: 0x4E04,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "exef0t",
        opcode: 0x4E24,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "exef1f",
        opcode: 0x4E40,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "exef1t",
        opcode: 0x4E42,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "exefaf",
        opcode: 0x4E00,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "exefat",
        opcode: 0x4E02,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "exetaf",
        opcode: 0x4E20,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "exetat",
        opcode: 0x4E22,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "jl",
        opcode: 0x4D00,
        mask: 0x7FE1,
        fmt: Fmt::RsOnly,
    },
    Op {
        name: "jmp",
        opcode: 0x4C00,
        mask: 0x7FE1,
        fmt: Fmt::RsOnly,
    },
    Op {
        name: "ld",
        opcode: 0x6401,
        mask: 0x7E01,
        fmt: Fmt::LdMinus,
    },
    Op {
        name: "ld",
        opcode: 0x6001,
        mask: 0x7E01,
        fmt: Fmt::LdPlus,
    },
    Op {
        name: "ld",
        opcode: 0x6000,
        mask: 0x7E01,
        fmt: Fmt::Ld0,
    },
    Op {
        name: "ld2w",
        opcode: 0x6601,
        mask: 0x7E21,
        fmt: Fmt::LdMinus,
    },
    Op {
        name: "ld2w",
        opcode: 0x6201,
        mask: 0x7E21,
        fmt: Fmt::LdPlus,
    },
    Op {
        name: "ld2w",
        opcode: 0x6200,
        mask: 0x7E21,
        fmt: Fmt::Ld0,
    },
    Op {
        name: "ldb",
        opcode: 0x7000,
        mask: 0x7E01,
        fmt: Fmt::Ld0,
    },
    Op {
        name: "ldi.s",
        opcode: 0x4001,
        mask: 0x7E01,
        fmt: Fmt::RImmS,
    },
    Op {
        name: "ldub",
        opcode: 0x7200,
        mask: 0x7E01,
        fmt: Fmt::Ld0,
    },
    Op {
        name: "mac",
        opcode: 0x2A00,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "macsu",
        opcode: 0x1A00,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "macu",
        opcode: 0x3A00,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "max",
        opcode: 0x2600,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "max",
        opcode: 0x3600,
        mask: 0x7EE3,
        fmt: Fmt::ARs,
    },
    Op {
        name: "max",
        opcode: 0x3602,
        mask: 0x7EEF,
        fmt: Fmt::AAs,
    },
    Op {
        name: "min",
        opcode: 0x2601,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "min",
        opcode: 0x3601,
        mask: 0x7EE3,
        fmt: Fmt::ARs,
    },
    Op {
        name: "min",
        opcode: 0x3603,
        mask: 0x7EEF,
        fmt: Fmt::AAs,
    },
    Op {
        name: "msb",
        opcode: 0x2800,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "msbsu",
        opcode: 0x1800,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "msbu",
        opcode: 0x3800,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "mul",
        opcode: 0x2E00,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "mulx",
        opcode: 0x2C00,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "mulxsu",
        opcode: 0x1C00,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "mulxu",
        opcode: 0x3C00,
        mask: 0x7E00,
        fmt: Fmt::Mac,
    },
    Op {
        name: "mv",
        opcode: 0x4000,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "mv2w",
        opcode: 0x5000,
        mask: 0x7E23,
        fmt: Fmt::RR,
    },
    Op {
        name: "mv2wfac",
        opcode: 0x3E00,
        mask: 0x7E2F,
        fmt: Fmt::RAs,
    },
    Op {
        name: "mv2wtac",
        opcode: 0x3E01,
        mask: 0x7EE3,
        fmt: Fmt::RsA,
    },
    Op {
        name: "mvac",
        opcode: 0x3E03,
        mask: 0x7EEF,
        fmt: Fmt::AAs,
    },
    Op {
        name: "mvb",
        opcode: 0x5400,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "mvf0f",
        opcode: 0x4400,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "mvf0t",
        opcode: 0x4401,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "mvfacg",
        opcode: 0x1E04,
        mask: 0x7E0F,
        fmt: Fmt::RAs,
    },
    Op {
        name: "mvfachi",
        opcode: 0x1E00,
        mask: 0x7E0F,
        fmt: Fmt::RAs,
    },
    Op {
        name: "mvfaclo",
        opcode: 0x1E02,
        mask: 0x7E0F,
        fmt: Fmt::RAs,
    },
    Op {
        name: "mvfc",
        opcode: 0x5200,
        mask: 0x7E01,
        fmt: Fmt::RCs,
    },
    Op {
        name: "mvtacg",
        opcode: 0x1E41,
        mask: 0x7EE1,
        fmt: Fmt::RsA,
    },
    Op {
        name: "mvtachi",
        opcode: 0x1E01,
        mask: 0x7EE1,
        fmt: Fmt::RsA,
    },
    Op {
        name: "mvtaclo",
        opcode: 0x1E21,
        mask: 0x7EE1,
        fmt: Fmt::RsA,
    },
    Op {
        name: "mvtc",
        opcode: 0x5600,
        mask: 0x7E01,
        fmt: Fmt::RsCd,
    },
    Op {
        name: "mvub",
        opcode: 0x5401,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "neg",
        opcode: 0x4605,
        mask: 0x7E1F,
        fmt: Fmt::ROnly,
    },
    Op {
        name: "neg",
        opcode: 0x5605,
        mask: 0x7EFF,
        fmt: Fmt::AOnly,
    },
    Op {
        name: "nop",
        opcode: 0x5E00,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "not",
        opcode: 0x4603,
        mask: 0x7E1F,
        fmt: Fmt::ROnly,
    },
    Op {
        name: "or",
        opcode: 0x0800,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "sac",
        opcode: 0x5209,
        mask: 0x7E2F,
        fmt: Fmt::RAs,
    },
    Op {
        name: "sachi",
        opcode: 0x4209,
        mask: 0x7E0F,
        fmt: Fmt::RAs,
    },
    Op {
        name: "rac",
        opcode: 0x5201,
        mask: 0x7E21,
        fmt: Fmt::Rac,
    },
    Op {
        name: "rachi",
        opcode: 0x4201,
        mask: 0x7E01,
        fmt: Fmt::RacA,
    },
    Op {
        name: "rtd",
        opcode: 0x5F60,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "rte",
        opcode: 0x5F40,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "sadd",
        opcode: 0x1223,
        mask: 0x7EEF,
        fmt: Fmt::AAs,
    },
    Op {
        name: "setf0f",
        opcode: 0x4611,
        mask: 0x7E1F,
        fmt: Fmt::ROnly,
    },
    Op {
        name: "setf0t",
        opcode: 0x4613,
        mask: 0x7E1F,
        fmt: Fmt::ROnly,
    },
    Op {
        name: "slae",
        opcode: 0x3220,
        mask: 0x7EE1,
        fmt: Fmt::ARs,
    },
    Op {
        name: "sleep",
        opcode: 0x5FC0,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "sll",
        opcode: 0x2200,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "sll",
        opcode: 0x3200,
        mask: 0x7EE1,
        fmt: Fmt::ARs,
    },
    Op {
        name: "slli",
        opcode: 0x2201,
        mask: 0x7E01,
        fmt: Fmt::RImmU,
    },
    Op {
        name: "slli",
        opcode: 0x3201,
        mask: 0x7EE1,
        fmt: Fmt::AImmShift,
    },
    Op {
        name: "slx",
        opcode: 0x460B,
        mask: 0x7E1F,
        fmt: Fmt::ROnly,
    },
    Op {
        name: "sra",
        opcode: 0x2400,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "sra",
        opcode: 0x3400,
        mask: 0x7EE1,
        fmt: Fmt::ARs,
    },
    Op {
        name: "srai",
        opcode: 0x2401,
        mask: 0x7E01,
        fmt: Fmt::RImmU,
    },
    Op {
        name: "srai",
        opcode: 0x3401,
        mask: 0x7EE1,
        fmt: Fmt::AImmShift,
    },
    Op {
        name: "srl",
        opcode: 0x2000,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "srl",
        opcode: 0x3000,
        mask: 0x7EE1,
        fmt: Fmt::ARs,
    },
    Op {
        name: "srli",
        opcode: 0x2001,
        mask: 0x7E01,
        fmt: Fmt::RImmU,
    },
    Op {
        name: "srli",
        opcode: 0x3001,
        mask: 0x7EE1,
        fmt: Fmt::AImmShift,
    },
    Op {
        name: "srx",
        opcode: 0x4609,
        mask: 0x7E1F,
        fmt: Fmt::ROnly,
    },
    Op {
        name: "st",
        opcode: 0x6800,
        mask: 0x7E01,
        fmt: Fmt::St0,
    },
    Op {
        name: "st",
        opcode: 0x6C1F,
        mask: 0x7E1F,
        fmt: Fmt::StAtMinusSp,
    },
    Op {
        name: "st",
        opcode: 0x6801,
        mask: 0x7E01,
        fmt: Fmt::StPlus,
    },
    Op {
        name: "st",
        opcode: 0x6C01,
        mask: 0x7E01,
        fmt: Fmt::StMinus,
    },
    Op {
        name: "st2w",
        opcode: 0x6A00,
        mask: 0x7E21,
        fmt: Fmt::St0,
    },
    Op {
        name: "st2w",
        opcode: 0x6E1F,
        mask: 0x7E3F,
        fmt: Fmt::StAtMinusSp,
    },
    Op {
        name: "st2w",
        opcode: 0x6A01,
        mask: 0x7E21,
        fmt: Fmt::StPlus,
    },
    Op {
        name: "st2w",
        opcode: 0x6E01,
        mask: 0x7E21,
        fmt: Fmt::StMinus,
    },
    Op {
        name: "stb",
        opcode: 0x7800,
        mask: 0x7E01,
        fmt: Fmt::St0,
    },
    Op {
        name: "stop",
        opcode: 0x5FE0,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "sub",
        opcode: 0x0000,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
    Op {
        name: "sub",
        opcode: 0x1001,
        mask: 0x7EE3,
        fmt: Fmt::ARs,
    },
    Op {
        name: "sub",
        opcode: 0x1003,
        mask: 0x7EEF,
        fmt: Fmt::AAs,
    },
    Op {
        name: "sub2w",
        opcode: 0x1000,
        mask: 0x7E23,
        fmt: Fmt::RR,
    },
    Op {
        name: "subi",
        opcode: 0x0001,
        mask: 0x7E01,
        fmt: Fmt::RImmShift,
    },
    Op {
        name: "trap",
        opcode: 0x5F00,
        mask: 0x7FE1,
        fmt: Fmt::TrapImm,
    },
    Op {
        name: "wait",
        opcode: 0x5F80,
        mask: 0x7FFF,
        fmt: Fmt::NoneOps,
    },
    Op {
        name: "xor",
        opcode: 0x0A00,
        mask: 0x7E01,
        fmt: Fmt::RR,
    },
];

fn rname(n: u32) -> String {
    // Binutils prints r15 by its preferred name `sp`.
    if n & 0xf == 15 {
        "sp".to_string()
    } else {
        format!("r{}", n & 0xf)
    }
}

fn aname(n: u32) -> String {
    format!("a{}", n & 1)
}

fn crname(n: u32) -> String {
    // Preferred names from d10v_predefined_registers (pname wins).
    match n & 0xf {
        0 => "psw".to_string(),
        1 => "bpsw".to_string(),
        2 => "pc".to_string(),
        3 => "bpc".to_string(),
        4 => "dpsw".to_string(),
        5 => "dpc".to_string(),
        7 => "rpt_c".to_string(),
        8 => "rpt_s".to_string(),
        9 => "rpt_e".to_string(),
        10 => "mod_s".to_string(),
        11 => "mod_e".to_string(),
        14 => "iba".to_string(),
        v => format!("cr{v}"),
    }
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    ((v << shift) as i32 >> shift) as i64
}

fn kind_of(name: &str) -> InstrKind {
    match name {
        "nop" => InstrKind::Nop,
        "bra.s" => InstrKind::Jump,
        "bl.s" | "jl" | "trap" => InstrKind::Call,
        "brf0f.s" | "brf0t.s" => InstrKind::CondJump,
        "jmp" => InstrKind::Jump,
        "rte" | "rtd" => InstrKind::Ret,
        _ => InstrKind::Normal,
    }
}

pub fn decode(word: u16, addr: u64, raw: &[u8]) -> Option<Instruction> {
    let ins16 = word & 0x7fff;
    let op = OPS.iter().find(|op| ins16 & op.mask == op.opcode)?;
    let ins = ins16 as u32;
    // Operand fields from d10v-operands: RDST/RSRC2 bits 8..5,
    // RSRC bits 4..1, ADST/ASRC2 bit 8, ASRC bit 4, ADST0 bit 0.
    let rd = rname((ins >> 5) & 0xf);
    let rs = rname((ins >> 1) & 0xf);
    let ad = aname((ins >> 8) & 1);
    let asrc = aname((ins >> 4) & 1);
    let imm4u = (ins >> 1) & 0xf;
    let imm4s = sext(imm4u, 4);
    let imm3s = sext((ins >> 1) & 0x7, 3);
    let mut target: Option<u64> = None;
    let operands = match op.fmt {
        Fmt::NoneOps => String::new(),
        Fmt::ROnly => rd.clone(),
        Fmt::AOnly => ad.clone(),
        Fmt::RR | Fmt::R2R => format!("{rd}, {rs}"),
        Fmt::ARs => format!("{ad}, {rs}"),
        Fmt::AAs | Fmt::A2A => format!("{ad}, {asrc}"),
        Fmt::RAs => format!("{rd}, {asrc}"),
        Fmt::RsA => format!("{rs}, {ad}"),
        Fmt::RsOnly => rs.clone(),
        Fmt::RImmU | Fmt::RImmShift => format!("{rd}, {}", fmt_imm(imm4u as i64)),
        Fmt::AImmShift => format!("{ad}, {}", fmt_imm(imm4u as i64)),
        Fmt::RImmS | Fmt::R2ImmS => format!("{rd}, {}", fmt_imm(imm4s)),
        Fmt::R2ImmU => format!("{rd}, {}", fmt_imm(imm4u as i64)),
        Fmt::Ld0 => format!("{rd}, @{rs}"),
        Fmt::LdPlus => format!("{rd}, @{rs}+"),
        Fmt::LdMinus => format!("{rd}, @{rs}-"),
        Fmt::St0 => format!("{rd}, @{rs}"),
        Fmt::StPlus => format!("{rd}, @{rs}+"),
        Fmt::StMinus => format!("{rd}, @{rs}-"),
        Fmt::StAtMinusSp => format!("{rd}, @-sp"),
        Fmt::Mac => format!("{}, {rd}, {rs}", aname(ins & 1)),
        Fmt::RCs => format!("{rd}, {}", crname((ins >> 1) & 0xf)),
        Fmt::RsCd => format!("{rs}, {}", crname((ins >> 5) & 0xf)),
        Fmt::Rac | Fmt::RacA => format!("{rd}, {asrc}, {}", fmt_imm(imm3s)),
        Fmt::CpFgC => format!("f{}, c", (ins >> 5) & 1),
        Fmt::CpFgF => format!("f{}, f{}", (ins >> 5) & 1, (ins >> 1) & 0x3),
        Fmt::Branch => {
            // ANUM8: signed byte, scaled by 4 (d10v-dis.c print_operand).
            let disp = (ins & 0xff) as u8 as i8 as i64 * 4;
            let t = addr.wrapping_add(disp as u64);
            target = Some(t);
            format!("0x{t:X}")
        }
        Fmt::TrapImm => fmt_imm(imm4u as i64),
    };
    let mut i = Instruction::new(addr, raw.to_vec(), op.name, &operands);
    i.kind = kind_of(op.name);
    i.target = target;
    Some(i)
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let chunk = &bytes[off..off + 2];
        let word = if le {
            u16::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u16::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base.wrapping_add(off as u64);
        match decode(word, addr, chunk) {
            Some(ins) => out.push(ins),
            None => {
                let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            }
        }
        off += 2;
    }
    out
}
