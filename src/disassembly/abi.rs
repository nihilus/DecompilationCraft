//! Compatibility façade for the shared calling-convention model.
//!
//! The single source of truth for ABI register assignment and ELF
//! `e_flags` refinement lives in [`crate::decompiler::abi`] (`AbiRules`,
//! `rules_for`, `rules_for_convention`). This module re-exports those
//! rules plus the legacy [`Abi`] label enum, whose argument/return
//! register queries delegate to `AbiRules` so no register table is
//! duplicated. `crate::abi` remains a valid public path.

use crate::isa::x86_64::canonical_reg;

pub use crate::decompiler::abi::{
    AbiRules, EF_ARM_ABI_FLOAT_HARD, EF_ARM_ABI_FLOAT_SOFT, EF_ARM_EABI_VER5, EF_MIPS_32,
    EF_MIPS_64, EF_MIPS_ABI, EF_MIPS_ABI_EABI32, EF_MIPS_ABI_EABI64, EF_MIPS_ABI_O32,
    EF_MIPS_ABI_O64, EF_MIPS_ABI2, argument_name_at_entry, is_confident, return_registers,
    rules_for, rules_for_convention,
};

/// Coarse calling-convention label used by legacy lifters and debuggers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Abi {
    SysV64,
    Win64,
    I386Cdecl,
    Aarch64Aapcs64,
    ArmAapcs,
    RiscvLp64d,
    MipsO32,
    Ppc64SysV,
    #[default]
    Unknown,
}

impl Abi {
    /// Parse a detection string produced by the ELF/PE/COFF loaders.
    pub fn from_str(s: &str) -> Self {
        let l = s.trim().to_ascii_lowercase();
        if l.contains("aapcs64") || l.contains("arm64") {
            Abi::Aarch64Aapcs64
        } else if l.contains("ppc64") || l.contains("powerpc64") {
            Abi::Ppc64SysV
        } else if l.contains("riscv") || l.contains("lp64d") {
            Abi::RiscvLp64d
        } else if l.contains("mips") {
            Abi::MipsO32
        } else if l.contains("microsoft x64") || l.contains("win64") {
            Abi::Win64
        } else if l.contains("cdecl") || l.contains("i386") {
            Abi::I386Cdecl
        } else if l.contains("aapcs") || l.contains("arm") {
            Abi::ArmAapcs
        } else if l.contains("system v amd64") || l.contains("sysv64") {
            Abi::SysV64
        } else {
            Abi::Unknown
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Abi::SysV64 => "System V AMD64 ABI",
            Abi::Win64 => "Microsoft x64",
            Abi::I386Cdecl => "cdecl",
            Abi::Aarch64Aapcs64 => "AAPCS64",
            Abi::ArmAapcs => "AAPCS",
            Abi::RiscvLp64d => "RISC-V LP64D",
            Abi::MipsO32 => "MIPS o32",
            Abi::Ppc64SysV => "System V PPC64",
            Abi::Unknown => "unknown",
        }
    }

    /// Integer argument registers, delegated to the canonical `AbiRules` table.
    pub fn arg_regs(&self) -> &'static [&'static str] {
        rules_for_convention(self.name())
            .map(|r| r.int_arg_regs)
            .unwrap_or(&[])
    }

    /// Integer return register, delegated to `AbiRules`.
    pub fn return_reg(&self) -> &'static str {
        rules_for_convention(self.name())
            .and_then(|r| r.return_regs.first().copied())
            .unwrap_or("")
    }

    /// Callee-saved integer registers for stack-frame/unwinding recovery.
    pub fn callee_saved(&self) -> &'static [&'static str] {
        match self {
            Abi::SysV64 => &["rbx", "rbp", "r12", "r13", "r14", "r15"],
            Abi::Win64 => &["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"],
            Abi::I386Cdecl => &["ebx", "ebp", "esi", "edi"],
            Abi::Aarch64Aapcs64 => &[
                "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29",
            ],
            Abi::ArmAapcs => &["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"],
            Abi::RiscvLp64d => &[
                "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
            ],
            Abi::MipsO32 => &[
                "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$gp", "$fp", "$ra",
            ],
            Abi::Ppc64SysV => &[
                "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
                "r26", "r27", "r28", "r29", "r30", "r31",
            ],
            Abi::Unknown => &[],
        }
    }

    /// Shadow (home) space reserved by the caller: 32 bytes on Win64.
    pub fn shadow_space(&self) -> usize {
        match self {
            Abi::Win64 => 32,
            _ => 0,
        }
    }

    /// Offset of a stack-passed argument, or `None` for register arguments.
    pub fn stack_arg_offset(&self, arg_index: usize, has_return_ptr: bool) -> Option<i64> {
        let (base, slot) = match self {
            Abi::SysV64 => (0_i64, 8_usize),
            Abi::Win64 => (32, 8),
            Abi::I386Cdecl => (4, 4),
            Abi::Aarch64Aapcs64 | Abi::RiscvLp64d => (0, 8),
            Abi::ArmAapcs => (0, 4),
            Abi::MipsO32 => (16, 4),
            Abi::Ppc64SysV => (48, 8),
            Abi::Unknown => return None,
        };
        let pos = arg_index.checked_add(has_return_ptr as usize)?;
        let stack_index = pos.checked_sub(self.arg_regs().len())?;
        let offset = i64::try_from(stack_index.checked_mul(slot)?).ok()?;
        offset.checked_add(base)
    }

    /// Canonical spelling of a register for variable recovery.
    pub fn canonicalize_reg(&self, name: &str) -> String {
        match self {
            Abi::SysV64 | Abi::Win64 | Abi::I386Cdecl => {
                let n = name.trim().to_ascii_lowercase();
                canonical_reg(&n)
            }
            _ => name.trim().to_ascii_lowercase(),
        }
    }
}
