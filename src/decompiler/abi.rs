//! Data-driven calling-convention rules for every ISA the loader knows.
//!
//! One `const` table keyed by `(format_kind, isa_id)` owns the register
//! assignment, stack argument base, return registers, indirect-result
//! (`sret`) register, pointer width and red-zone flag. ELF header
//! `e_flags` refine the isa key where an ISA has more than one ABI
//! (ARM hard/soft float, MIPS o32/o64/n32/n64).
//!
//! Sources:
//! - ARM IHI 0042 (AAPCS32), ARM IHI 0055 (AAPCS64); ELF `e_flags`
//!   from `/usr/include/elf.h` (`EF_ARM_ABI_FLOAT_SOFT` 0x200,
//!   `EF_ARM_ABI_FLOAT_HARD` 0x400, `EF_ARM_EABI_VER5` 0x05000000)
//!   and binutils `include/elf/arm.h`.
//! - MIPS psABI / binutils `include/elf/mips.h` and `/usr/include/elf.h`:
//!   `EF_MIPS_ABI` 0x0000f000, `EF_MIPS_ABI_O32` 0x1000,
//!   `EF_MIPS_ABI_O64` 0x2000, `EF_MIPS_ABI_EABI32` 0x3000 (n32),
//!   `EF_MIPS_ABI_EABI64` 0x4000 (n64), `EF_MIPS_32BITMODE` 0x100,
//!   `EF_MIPS_ABI2` 0x20.
//! - System V ABI PowerPC32 / PowerPC64 ELFv2 (r3 is the sret pointer
//!   in ELFv2; ELFv1 function symbols point to `.opd` descriptors).
//! - RISC-V psABI (integer `a0`-`a7`, FP `fa0`-`fa7`, `a0`/`a1` pair
//!   return for types wider than XLEN, `fa0`/`fa1` for FP).
//! - System V AMD64 ABI / Microsoft x64 / i386 SysV and Win32 ABIs.

use crate::model::Database;

/// Register assignment and stack layout for one ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbiRules {
    pub name: &'static str,
    /// Integer/pointer argument registers in order.
    pub int_arg_regs: &'static [&'static str],
    /// Floating-point argument registers in order (empty for soft-float).
    pub fp_arg_regs: &'static [&'static str],
    /// Offset from the stack pointer at which the first stack argument
    /// lives (`None` when stack arguments are not described).
    pub stack_arg_base: Option<u8>,
    /// Registers that may carry a return value.
    pub return_regs: &'static [&'static str],
    /// Register holding an indirect-result (sret) pointer, when any.
    /// For AAPCS32 this is `r0`, which consumes the first integer
    /// argument slot; for AAPCS64 and PPC64 ELFv2 it is a dedicated
    /// register (`x8` / `r3`).
    pub sret_reg: Option<&'static str>,
    pub pointer_bits: u8,
    pub red_zone: bool,
}

/// ELF `e_flags` bits for ARM EABI (`/usr/include/elf.h`, binutils
/// `include/elf/arm.h`, ARM ELF ABI addenda).
pub const EF_ARM_EABI_VER5: u32 = 0x0500_0000;
pub const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x0000_0200;
pub const EF_ARM_ABI_FLOAT_HARD: u32 = 0x0000_0400;

/// ELF `e_flags` bits for MIPS (`/usr/include/elf.h`, binutils
/// `include/elf/mips.h`, MIPS psABI). `EF_MIPS_ABI_EABI32` is the n32
/// ABI and `EF_MIPS_ABI_EABI64` is n64.
pub const EF_MIPS_ABI: u32 = 0x0000_f000;
pub const EF_MIPS_ABI_O32: u32 = 0x0000_1000;
pub const EF_MIPS_ABI_O64: u32 = 0x0000_2000;
pub const EF_MIPS_ABI_EABI32: u32 = 0x0000_3000;
pub const EF_MIPS_ABI_EABI64: u32 = 0x0000_4000;
pub const EF_MIPS_ABI2: u32 = 0x0000_0020;
pub const EF_MIPS_32: u32 = 0x0000_0100; // EF_MIPS_32BITMODE in glibc elf.h
pub const EF_MIPS_64: u32 = 0x0000_8000;

const SYSV64: AbiRules = AbiRules {
    name: "System V AMD64 ABI",
    int_arg_regs: &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
    fp_arg_regs: &[
        "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
    ],
    stack_arg_base: Some(8),
    return_regs: &["rax", "rdx", "xmm0", "xmm1"],
    sret_reg: Some("rdi"),
    pointer_bits: 64,
    red_zone: true,
};

const WIN64: AbiRules = AbiRules {
    name: "Microsoft x64",
    int_arg_regs: &["rcx", "rdx", "r8", "r9"],
    fp_arg_regs: &["xmm0", "xmm1", "xmm2", "xmm3"],
    stack_arg_base: Some(8),
    return_regs: &["rax", "xmm0"],
    sret_reg: Some("rcx"),
    pointer_bits: 64,
    red_zone: false,
};

const I386_CDECL: AbiRules = AbiRules {
    name: "cdecl (i386 SysV)",
    int_arg_regs: &[],
    fp_arg_regs: &[],
    stack_arg_base: Some(4),
    return_regs: &["eax", "edx", "st0"],
    sret_reg: None,
    pointer_bits: 32,
    red_zone: false,
};

const I386_STDCALL: AbiRules = AbiRules {
    name: "stdcall",
    ..I386_CDECL
};

const I386_FASTCALL: AbiRules = AbiRules {
    name: "fastcall",
    int_arg_regs: &["ecx", "edx"],
    ..I386_CDECL
};

const I386_THISCALL: AbiRules = AbiRules {
    name: "thiscall",
    int_arg_regs: &["ecx"],
    ..I386_CDECL
};

const AAPCS_HARD: AbiRules = AbiRules {
    name: "AAPCS (hard-float)",
    int_arg_regs: &["r0", "r1", "r2", "r3"],
    fp_arg_regs: &["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7"],
    stack_arg_base: Some(0),
    return_regs: &["r0", "r1", "s0", "d0"],
    sret_reg: Some("r0"),
    pointer_bits: 32,
    red_zone: false,
};

const AAPCS_SOFT: AbiRules = AbiRules {
    name: "AAPCS (soft-float)",
    int_arg_regs: &["r0", "r1", "r2", "r3"],
    fp_arg_regs: &[],
    stack_arg_base: Some(0),
    return_regs: &["r0", "r1"],
    sret_reg: Some("r0"),
    pointer_bits: 32,
    red_zone: false,
};

const AAPCS_GENERIC: AbiRules = AbiRules {
    name: "AAPCS",
    int_arg_regs: &["r0", "r1", "r2", "r3"],
    fp_arg_regs: &[],
    stack_arg_base: Some(0),
    return_regs: &["r0", "r1"],
    sret_reg: Some("r0"),
    pointer_bits: 32,
    red_zone: false,
};

const AAPCS64: AbiRules = AbiRules {
    name: "AAPCS64",
    int_arg_regs: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
    fp_arg_regs: &["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7"],
    stack_arg_base: Some(0),
    return_regs: &["x0", "x1", "s0", "d0"],
    sret_reg: Some("x8"),
    pointer_bits: 64,
    red_zone: false,
};

const WIN_ARM64: AbiRules = AbiRules {
    name: "Windows ARM64 (AAPCS64)",
    int_arg_regs: &["x0", "x1", "x2", "x3"],
    fp_arg_regs: &["d0", "d1", "d2", "d3"],
    stack_arg_base: Some(0),
    return_regs: &["x0", "s0", "d0"],
    sret_reg: Some("x8"),
    pointer_bits: 64,
    red_zone: false,
};

const MIPS_O32_HARD: AbiRules = AbiRules {
    name: "MIPS o32 (hard-float)",
    int_arg_regs: &["$a0", "$a1", "$a2", "$a3"],
    fp_arg_regs: &["$f12", "$f14"],
    stack_arg_base: Some(16),
    return_regs: &["$v0", "$v1", "$f0"],
    sret_reg: Some("$v0"),
    pointer_bits: 32,
    red_zone: false,
};

const MIPS_O32_SOFT: AbiRules = AbiRules {
    name: "MIPS o32 (soft-float)",
    int_arg_regs: &["$a0", "$a1", "$a2", "$a3"],
    fp_arg_regs: &[],
    stack_arg_base: Some(16),
    return_regs: &["$v0", "$v1"],
    sret_reg: Some("$v0"),
    pointer_bits: 32,
    red_zone: false,
};

const MIPS_O64: AbiRules = AbiRules {
    name: "MIPS o64",
    int_arg_regs: &["$a0", "$a1", "$a2", "$a3"],
    fp_arg_regs: &["$f12", "$f14"],
    stack_arg_base: Some(16),
    return_regs: &["$v0", "$v1", "$f0"],
    sret_reg: Some("$v0"),
    pointer_bits: 64,
    red_zone: false,
};

const MIPS_N32: AbiRules = AbiRules {
    name: "MIPS n32",
    int_arg_regs: &["$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7"],
    fp_arg_regs: &["$f12", "$f14", "$f16", "$f18"],
    stack_arg_base: Some(16),
    return_regs: &["$v0", "$v1", "$f0"],
    sret_reg: Some("$v0"),
    pointer_bits: 32,
    red_zone: false,
};

const MIPS_N64: AbiRules = AbiRules {
    name: "MIPS n64 (EABI64)",
    int_arg_regs: &["$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7"],
    fp_arg_regs: &[
        "$f12", "$f14", "$f16", "$f18", "$f24", "$f26", "$f28", "$f30",
    ],
    stack_arg_base: Some(16),
    return_regs: &["$v0", "$v1", "$f0"],
    sret_reg: Some("$v0"),
    pointer_bits: 64,
    red_zone: false,
};

const MIPS_HEURISTIC: AbiRules = AbiRules {
    name: "MIPS o32/n64 (heuristic)",
    int_arg_regs: &["$a0", "$a1", "$a2", "$a3"],
    fp_arg_regs: &["$f12", "$f14"],
    stack_arg_base: Some(16),
    return_regs: &["$v0", "$v1", "$f0"],
    sret_reg: Some("$v0"),
    pointer_bits: 32,
    red_zone: false,
};

const PPC32_SYSV: AbiRules = AbiRules {
    name: "System V PPC32",
    int_arg_regs: &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
    fp_arg_regs: &["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8"],
    stack_arg_base: Some(8),
    return_regs: &["r3", "r4", "f1"],
    sret_reg: Some("r3"),
    pointer_bits: 32,
    red_zone: false,
};

const PPC64_ELFV1: AbiRules = AbiRules {
    name: "System V PPC64 (ELFv1)",
    int_arg_regs: &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
    fp_arg_regs: &["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8"],
    stack_arg_base: Some(8),
    return_regs: &["r3", "r4", "f1"],
    // ELFv1 function symbols point at `.opd` descriptors; r3 also
    // receives the sret pointer for struct returns, but there is no
    // dedicated sret register in the ELFv2 sense.
    sret_reg: None,
    pointer_bits: 64,
    red_zone: false,
};

const PPC64_ELFV2: AbiRules = AbiRules {
    name: "System V PPC64 (ELFv2)",
    int_arg_regs: &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
    fp_arg_regs: &["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8"],
    stack_arg_base: Some(8),
    return_regs: &["r3", "r4", "f1"],
    sret_reg: Some("r3"),
    pointer_bits: 64,
    red_zone: false,
};

const RISCV_LP64: AbiRules = AbiRules {
    name: "RISC-V LP64D",
    int_arg_regs: &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
    fp_arg_regs: &["fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7"],
    stack_arg_base: Some(0),
    return_regs: &["a0", "a1", "fa0", "fa1"],
    sret_reg: Some("a0"),
    pointer_bits: 64,
    red_zone: false,
};

const RISCV_ILP32: AbiRules = AbiRules {
    name: "RISC-V ILP32",
    int_arg_regs: &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
    fp_arg_regs: &["fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7"],
    stack_arg_base: Some(0),
    return_regs: &["a0", "a1", "fa0", "fa1"],
    sret_reg: Some("a0"),
    pointer_bits: 32,
    red_zone: false,
};

type AbiKey = (&'static str, &'static str);

/// Every ABI, keyed by `(format_kind, isa_id)`. Synthetic isa ids
/// (`aarch32_hard`, `mips_n32`, ...) are derived from ELF `e_flags`
/// by [`rules_for`]; `"conv"` keys are selected by
/// [`rules_for_convention`] for per-callee x86 calling conventions.
pub const ABI_RULES: &[(AbiKey, AbiRules)] = &[
    (("elf", "x86_64"), SYSV64),
    (("macho", "x86_64"), SYSV64),
    (("raw", "x86_64"), SYSV64),
    (("pe", "x86_64"), WIN64),
    (("coff", "x86_64"), WIN64),
    (("elf", "i386"), I386_CDECL),
    (("macho", "i386"), I386_CDECL),
    (("raw", "i386"), I386_CDECL),
    (("pe", "i386"), I386_CDECL),
    (("coff", "i386"), I386_CDECL),
    (("elf", "aarch32_hard"), AAPCS_HARD),
    (("elf", "aarch32_soft"), AAPCS_SOFT),
    (("elf", "aarch32"), AAPCS_GENERIC),
    (("elf", "aarch32be_hard"), AAPCS_HARD),
    (("elf", "aarch32be_soft"), AAPCS_SOFT),
    (("elf", "aarch32be"), AAPCS_GENERIC),
    (("macho", "aarch32"), AAPCS_GENERIC),
    (("macho", "aarch32be"), AAPCS_GENERIC),
    (("elf", "aarch64"), AAPCS64),
    (("elf", "aarch64be"), AAPCS64),
    (("macho", "aarch64"), AAPCS64),
    (("macho", "aarch64be"), AAPCS64),
    (("pe", "aarch64"), WIN_ARM64),
    (("coff", "aarch64"), WIN_ARM64),
    (("elf", "mips_o32_hard"), MIPS_O32_HARD),
    (("elf", "mips_o32_soft"), MIPS_O32_SOFT),
    (("elf", "mips_o64"), MIPS_O64),
    (("elf", "mips_n32"), MIPS_N32),
    (("elf", "mips_n64"), MIPS_N64),
    (("elf", "mips"), MIPS_HEURISTIC),
    (("elf", "mipsbe"), MIPS_HEURISTIC),
    (("elf", "mips16"), MIPS_HEURISTIC),
    (("elf", "mips16be"), MIPS_HEURISTIC),
    (("elf", "micromips"), MIPS_HEURISTIC),
    (("elf", "micromipsbe"), MIPS_HEURISTIC),
    (("elf", "ppc32"), PPC32_SYSV),
    (("elf", "ppc32le"), PPC32_SYSV),
    (("elf", "ppc64"), PPC64_ELFV1),
    (("elf", "ppc64le"), PPC64_ELFV2),
    (("elf", "rv64"), RISCV_LP64),
    (("elf", "riscv64"), RISCV_LP64),
    (("elf", "rv32"), RISCV_ILP32),
    (("elf", "riscv32"), RISCV_ILP32),
    (("conv", "sysv64"), SYSV64),
    (("conv", "ms64"), WIN64),
    (("conv", "cdecl"), I386_CDECL),
    (("conv", "stdcall"), I386_STDCALL),
    (("conv", "fastcall"), I386_FASTCALL),
    (("conv", "thiscall"), I386_THISCALL),
];

fn lookup(format: &str, isa: &str) -> Option<&'static AbiRules> {
    ABI_RULES
        .iter()
        .find(|((f, i), _)| *f == format && *i == isa)
        .map(|(_, rules)| rules)
}

fn elf_mips_isa(isa: &str, flags: u32) -> &'static str {
    match flags & EF_MIPS_ABI {
        // EF_MIPS_32BITMODE (0x100, glibc elf.h) marks o32 code on a
        // 64-bit-capable CPU executing in 32-bit mode: still o32
        // registers and 32-bit pointers, not n32 (readelf prints
        // "o32, ..., 32bitmode"). n32 is EABI32 (0x3000) or ABI2.
        EF_MIPS_ABI_O32 => "mips_o32_hard",
        EF_MIPS_ABI_O64 => "mips_o64",
        EF_MIPS_ABI_EABI32 => "mips_n32",
        EF_MIPS_ABI_EABI64 => "mips_n64",
        _ if flags & EF_MIPS_ABI2 != 0 => "mips_n32",
        _ if isa == "mips64" => "mips_n64",
        _ => "mips",
    }
}

fn elf_arm_isa(isa: &str, flags: u32) -> &'static str {
    let suffix = if flags & EF_ARM_ABI_FLOAT_HARD != 0 {
        "_hard"
    } else if flags & EF_ARM_ABI_FLOAT_SOFT != 0 {
        "_soft"
    } else {
        ""
    };
    match isa {
        "aarch32" => {
            if suffix.is_empty() {
                "aarch32"
            } else {
                // Static keys for the two flag-derived variants.
                if suffix == "_hard" {
                    "aarch32_hard"
                } else {
                    "aarch32_soft"
                }
            }
        }
        "aarch32be" => {
            if suffix == "_hard" {
                "aarch32be_hard"
            } else if suffix == "_soft" {
                "aarch32be_soft"
            } else {
                "aarch32be"
            }
        }
        _ => "aarch32",
    }
}

/// Select ABI rules for the loaded database using format, ISA and ELF
/// `e_flags` (`Database::elf_abi_flags`).
pub fn rules_for(db: &Database) -> Option<&'static AbiRules> {
    let format = db.format.as_str();
    let isa = db.isa.as_str();
    let flags = if format == "elf" {
        db.elf_abi_flags.unwrap_or(0)
    } else {
        0
    };
    let effective = match (format, isa) {
        ("elf", "aarch32" | "aarch32be") => elf_arm_isa(isa, flags),
        (
            "elf",
            "mips" | "mipsbe" | "mips16" | "mips16be" | "micromips" | "micromipsbe" | "mips64",
        ) => elf_mips_isa(isa, flags),
        _ => isa,
    };
    lookup(format, effective)
}

/// ABI rules for an explicit calling-convention name (per-callee x86
/// conventions such as `stdcall`/`fastcall`/`thiscall`).
pub fn rules_for_convention(conv: &str) -> Option<&'static AbiRules> {
    let c = conv.trim().to_ascii_lowercase();
    let (format, key): (&str, &str) =
        if c.contains("ms64") || c.contains("win64") || c.contains("microsoft x64") {
            ("conv", "ms64")
        } else if c.contains("stdcall") {
            ("conv", "stdcall")
        } else if c.contains("fastcall") {
            ("conv", "fastcall")
        } else if c.contains("thiscall") {
            ("conv", "thiscall")
        } else if c.contains("cdecl") || c.contains("i386") {
            ("conv", "cdecl")
        } else if c.contains("sysv") || c.contains("amd64") {
            ("conv", "sysv64")
        } else if c.contains("aapcs64") || c.contains("arm64") {
            if c.contains("windows") {
                ("pe", "aarch64")
            } else {
                ("elf", "aarch64")
            }
        } else if c.contains("hard-float") {
            ("elf", "aarch32_hard")
        } else if c.contains("soft-float") {
            ("elf", "aarch32_soft")
        } else if c.contains("aapcs") || c.contains("arm") {
            ("elf", "aarch32")
        } else if c.contains("mips n64") || c.contains("eabi64") {
            ("elf", "mips_n64")
        } else if c.contains("mips n32") || c.contains("eabi32") {
            ("elf", "mips_n32")
        } else if c.contains("mips o64") {
            ("elf", "mips_o64")
        } else if c.contains("mips") {
            ("elf", "mips_o32_hard")
        } else if c.contains("riscv") || c.contains("lp64d") {
            ("elf", "riscv64")
        } else if c.contains("ppc64") || c.contains("powerpc64") {
            ("elf", "ppc64")
        } else {
            return None;
        };
    lookup(format, key)
}

/// True when the rule is backed by an exact `(format, isa)` or ELF
/// `e_flags` match, not a generic heuristic or unknown fallback.
pub fn is_confident(rules: &AbiRules) -> bool {
    rules.name != "unknown" && !rules.name.contains("heuristic")
}

/// Registers that may carry the return value.
pub fn return_registers(rules: &'static AbiRules) -> &'static [&'static str] {
    rules.return_regs
}

/// Normalise a lifter register token (strip MIPS `$`, lowercase).
fn normalize_reg(reg: &str) -> String {
    reg.trim().trim_start_matches('$').to_ascii_lowercase()
}

/// Maps an entry-visible register name to `a1..aN` at 0-based argument
/// slot `index`. Both integer and FP registers for that slot are
/// accepted (e.g. AAPCS64 `x0`/`w0`/`d0`/`s0` -> `a1`, ARM hard-float
/// `r0`/`s0`/`d0` -> `a1`, MIPS o32 `$a0`/`$f12` -> `a1`).
///
/// Returns `None` when `reg_name` is not an argument register of this
/// ABI at `index` (including `x8` sret pointers and stack-only ABIs).
/// The AAPCS32 `r0` sret pointer shift is not applied here because
/// struct returns are not inferred without debug info.
pub fn argument_name_at_entry(
    rules: &'static AbiRules,
    reg_name: &str,
    index: usize,
) -> Option<String> {
    let reg = normalize_reg(reg_name);
    if reg.is_empty() {
        return None;
    }
    let int_reg = rules.int_arg_regs.get(index).map(|r| normalize_reg(r));
    let fp_reg = rules.fp_arg_regs.get(index).map(|r| normalize_reg(r));
    let hit = match (int_reg, fp_reg) {
        (Some(i), Some(f)) => {
            let extra = f
                .strip_prefix('d')
                .filter(|n| n.chars().all(|c| c.is_ascii_digit()) && *n == index.to_string())
                .map(|n| format!("s{n}"));
            reg == i || reg == f || reg == format!("w{index}") || extra.is_some_and(|s| reg == s)
        }
        (Some(i), None) => reg == i || reg == format!("w{index}"),
        (None, Some(f)) => reg == f,
        (None, None) => false,
    };
    hit.then(|| format!("a{}", index + 1))
}
