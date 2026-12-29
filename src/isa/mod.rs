//! ISA disassembler registry, the way Ghidra separates Processors from
//! the analysis front-end: a loader says which ISA (and byte order) a
//! binary is, the registry hands back the decoder, and everything
//! downstream only sees `Instruction`s.
//!
//! Coverage: subset decoders for most registered ISAs, including
//! x86-64/i386, AArch64, AArch32, RISC-V, MIPS, PowerPC, SuperH, AVR8,
//! MC68000, PDP-11, the `~/alf` families (LoongArch, NDS32, nanoMIPS,
//! s390x) and most of Ghidra's processor list (see `names`).

pub mod aarch64;
pub mod alpha;
pub mod arc;
pub mod arm32;
pub mod avr8;
pub mod bpf;
pub mod cil;
pub mod cp1600;
pub mod cr16;
pub mod cris;
pub mod d10v;
pub mod d30v;
pub mod dalvik;
pub mod data;
pub mod dlx;
pub mod fr30;
pub mod frv;
pub mod h8300;
pub mod hcs08;
pub mod hcs12;
pub mod hexagon;
pub mod hppa;
pub mod i8048;
pub mod i8051;
pub mod i8085;
pub mod i8086;
pub mod i860;
pub mod ia64;
pub mod ip2k;
pub mod iq2000;
pub mod jvm;
pub mod lm32;
pub mod loongarch;
pub mod m16c;
pub mod m32c;
pub mod m32r;
pub mod m6502;
pub mod m6800;
pub mod m68k;
pub mod m8c;
pub mod mcore;
pub mod mcs96;
pub mod mdmx;
pub mod mep;
pub mod microblaze;
pub mod micromips;
pub mod mips;
pub mod mips16;
pub mod mips_dsp;
pub mod mipsx;
pub mod mmix;
pub mod mn10200;
pub mod mn10300;
pub mod moxie;
pub mod msp430;
pub mod mt;
pub mod nanomips;
pub mod nds32;
pub mod nios2;
pub mod or1k;
pub mod pdp11;
pub mod pic;
pub mod pj;
pub mod ppc;
pub mod pru;
pub mod riscv;
pub mod rl78;
pub mod rx;
pub mod s390x;
pub mod score;
pub mod sh4;
pub mod sm83;
pub mod sparc;
pub mod spu;
pub mod tic54x;
pub mod tilegx;
pub mod toy;
pub mod tricore;
pub mod v850;
pub mod vax;
pub mod vb_pcode;
pub mod w65;
pub mod wasm;
pub mod x86_64;
pub mod xc16x;
pub mod xstormy16;
pub mod xtensa;
pub mod z80;
pub mod z8k;

use crate::model::Instruction;

pub trait Isa: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction>;
}

pub struct X86_64Isa;
impl Isa for X86_64Isa {
    fn id(&self) -> &'static str {
        "x86_64"
    }
    fn name(&self) -> &'static str {
        "MetaPC (x86-64)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        x86_64::linear_sweep(bytes, base)
    }
}

pub struct I8086Isa;
impl Isa for I8086Isa {
    fn id(&self) -> &'static str {
        "i8086"
    }
    fn name(&self) -> &'static str {
        "Intel 8086"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        i8086::sweep(bytes, base)
    }
}

pub struct Arm32Isa {
    pub little_endian: bool,
}
impl Isa for Arm32Isa {
    fn id(&self) -> &'static str {
        if self.little_endian {
            "aarch32"
        } else {
            "aarch32be"
        }
    }
    fn name(&self) -> &'static str {
        "ARM AArch32"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        arm32::sweep(bytes, base, self.little_endian)
    }
}

pub struct AlphaIsa {
    pub little_endian: bool,
}
impl Isa for AlphaIsa {
    fn id(&self) -> &'static str {
        "alpha"
    }
    fn name(&self) -> &'static str {
        "DEC Alpha"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        alpha::sweep(bytes, base, self.little_endian)
    }
}

pub struct AArch64Isa {
    pub little_endian: bool,
}
impl Isa for AArch64Isa {
    fn id(&self) -> &'static str {
        "aarch64"
    }
    fn name(&self) -> &'static str {
        "ARM AArch64"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        aarch64::sweep(bytes, base, self.little_endian)
    }
}

pub struct RiscvIsa {
    pub is64: bool,
}
impl Isa for RiscvIsa {
    fn id(&self) -> &'static str {
        if self.is64 { "rv64" } else { "rv32" }
    }
    fn name(&self) -> &'static str {
        if self.is64 { "RISC-V 64" } else { "RISC-V 32" }
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        riscv::sweep(bytes, base, self.is64)
    }
}

pub struct MipsIsa {
    pub little_endian: bool,
}
impl Isa for MipsIsa {
    fn id(&self) -> &'static str {
        if self.little_endian { "mips" } else { "mipsbe" }
    }
    fn name(&self) -> &'static str {
        "MIPS"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mips::sweep(bytes, base, self.little_endian)
    }
}

pub struct MipsDspIsa {
    pub little_endian: bool,
}
impl Isa for MipsDspIsa {
    fn id(&self) -> &'static str {
        if self.little_endian {
            "mipsdsp"
        } else {
            "mipsdspbe"
        }
    }
    fn name(&self) -> &'static str {
        "MIPS32 DSP ASE"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mips_dsp::sweep(bytes, base, self.little_endian)
    }
}

pub struct Mips16Isa {
    pub little_endian: bool,
}
impl Isa for Mips16Isa {
    fn id(&self) -> &'static str {
        if self.little_endian {
            "mips16"
        } else {
            "mips16be"
        }
    }
    fn name(&self) -> &'static str {
        "MIPS16e"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mips16::sweep(bytes, base, self.little_endian)
    }
}

pub struct VaxIsa;
impl Isa for VaxIsa {
    fn id(&self) -> &'static str {
        "vax"
    }
    fn name(&self) -> &'static str {
        "DEC VAX"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        vax::sweep(bytes, base)
    }
}

pub struct PpcIsa {
    pub little_endian: bool,
}
impl Isa for PpcIsa {
    fn id(&self) -> &'static str {
        "ppc"
    }
    fn name(&self) -> &'static str {
        "PowerPC"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        ppc::sweep(bytes, base, self.little_endian)
    }
}

pub struct Sh4Isa;
impl Isa for Sh4Isa {
    fn id(&self) -> &'static str {
        "sh4"
    }
    fn name(&self) -> &'static str {
        "SuperH4"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        sh4::sweep(bytes, base)
    }
}

pub struct Avr8Isa;
impl Isa for Avr8Isa {
    fn id(&self) -> &'static str {
        "avr8"
    }
    fn name(&self) -> &'static str {
        "AVR8"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        avr8::sweep(bytes, base)
    }
}

pub struct MdmxIsa {
    pub little_endian: bool,
}
impl Isa for MdmxIsa {
    fn id(&self) -> &'static str {
        "mdmx"
    }
    fn name(&self) -> &'static str {
        "MIPS MDMX (MadMax)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mdmx::sweep(bytes, base, self.little_endian)
    }
}

pub struct MicromipsIsa {
    pub little_endian: bool,
}
impl Isa for MicromipsIsa {
    fn id(&self) -> &'static str {
        if self.little_endian {
            "micromips"
        } else {
            "micromipsbe"
        }
    }
    fn name(&self) -> &'static str {
        "microMIPS32"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        micromips::sweep(bytes, base, self.little_endian)
    }
}

pub struct M68kIsa {
    pub little_endian: bool,
}
impl Isa for M68kIsa {
    fn id(&self) -> &'static str {
        "mc68k"
    }
    fn name(&self) -> &'static str {
        "MC68000"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        m68k::sweep(bytes, base, self.little_endian)
    }
}

pub struct Pdp11Isa;
impl Isa for Pdp11Isa {
    fn id(&self) -> &'static str {
        "pdp11"
    }
    fn name(&self) -> &'static str {
        "PDP-11"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        pdp11::sweep(bytes, base)
    }
}

pub struct VbPCodeIsa;
impl Isa for VbPCodeIsa {
    fn id(&self) -> &'static str {
        "vb_pcode"
    }
    fn name(&self) -> &'static str {
        "VB5/VB6 P-Code"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        vb_pcode::sweep(bytes, base)
    }
}

pub struct JvmIsa;
impl Isa for JvmIsa {
    fn id(&self) -> &'static str {
        "jvm"
    }
    fn name(&self) -> &'static str {
        "JVM bytecode"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        jvm::sweep(bytes, base)
    }
}

pub struct CilIsa;
impl Isa for CilIsa {
    fn id(&self) -> &'static str {
        "cil"
    }
    fn name(&self) -> &'static str {
        "CIL (ECMA-335)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        cil::sweep(bytes, base)
    }
}

pub struct M6502Isa;
impl Isa for M6502Isa {
    fn id(&self) -> &'static str {
        "6502"
    }
    fn name(&self) -> &'static str {
        "MOS 6502"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        m6502::sweep(bytes, base)
    }
}

pub struct M6800Isa;
impl Isa for M6800Isa {
    fn id(&self) -> &'static str {
        "6800"
    }
    fn name(&self) -> &'static str {
        "Motorola 6800"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        m6800::sweep(bytes, base)
    }
}

pub struct I8085Isa;
impl Isa for I8085Isa {
    fn id(&self) -> &'static str {
        "8085"
    }
    fn name(&self) -> &'static str {
        "Intel 8085"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        i8085::sweep(bytes, base)
    }
}

pub struct BpfIsa {
    pub little_endian: bool,
}
impl Isa for BpfIsa {
    fn id(&self) -> &'static str {
        "bpf"
    }
    fn name(&self) -> &'static str {
        "BPF / eBPF"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        bpf::sweep(bytes, base, self.little_endian)
    }
}

pub struct DalvikIsa;
impl Isa for DalvikIsa {
    fn id(&self) -> &'static str {
        "dalvik"
    }
    fn name(&self) -> &'static str {
        "Dalvik bytecode"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        dalvik::sweep(bytes, base, true)
    }
}

pub struct LoongArchIsa {
    pub little_endian: bool,
    pub is64: bool,
}
impl Isa for LoongArchIsa {
    fn id(&self) -> &'static str {
        if self.is64 {
            "loongarch64"
        } else {
            "loongarch32"
        }
    }
    fn name(&self) -> &'static str {
        if self.is64 {
            "LoongArch64"
        } else {
            "LoongArch32"
        }
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        loongarch::sweep(bytes, base, self.little_endian)
    }
}

pub struct SparcIsa {
    pub little_endian: bool,
    pub is64: bool,
}
impl Isa for SparcIsa {
    fn id(&self) -> &'static str {
        if self.is64 { "sparc64" } else { "sparc" }
    }
    fn name(&self) -> &'static str {
        if self.is64 { "SPARC64" } else { "SPARC" }
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        sparc::sweep(bytes, base, self.little_endian, self.is64)
    }
}

pub struct Z80Isa;
impl Isa for Z80Isa {
    fn id(&self) -> &'static str {
        "z80"
    }
    fn name(&self) -> &'static str {
        "Z80"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        z80::sweep(bytes, base)
    }
}

pub struct Hcs08Isa;
impl Isa for Hcs08Isa {
    fn id(&self) -> &'static str {
        "hcs08"
    }
    fn name(&self) -> &'static str {
        "HCS08"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        hcs08::sweep(bytes, base)
    }
}

pub struct Hcs12Isa;
impl Isa for Hcs12Isa {
    fn id(&self) -> &'static str {
        "hcs12"
    }
    fn name(&self) -> &'static str {
        "HCS12"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        hcs12::sweep(bytes, base)
    }
}

pub struct I8048Isa;
impl Isa for I8048Isa {
    fn id(&self) -> &'static str {
        "8048"
    }
    fn name(&self) -> &'static str {
        "Intel 8048"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        i8048::sweep(bytes, base)
    }
}

pub struct I8051Isa;
impl Isa for I8051Isa {
    fn id(&self) -> &'static str {
        "8051"
    }
    fn name(&self) -> &'static str {
        "Intel 8051"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        i8051::sweep(bytes, base)
    }
}

pub struct Mcs96Isa;
impl Isa for Mcs96Isa {
    fn id(&self) -> &'static str {
        "mcs96"
    }
    fn name(&self) -> &'static str {
        "MCS-96"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mcs96::sweep(bytes, base)
    }
}

pub struct Cp1600Isa {
    pub little_endian: bool,
}
impl Isa for Cp1600Isa {
    fn id(&self) -> &'static str {
        "cp1600"
    }
    fn name(&self) -> &'static str {
        "CP-1600 (CP1610)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        cp1600::sweep(bytes, base, self.little_endian)
    }
}

pub struct Msp430Isa {
    pub little_endian: bool,
}
impl Isa for Msp430Isa {
    fn id(&self) -> &'static str {
        "msp430"
    }
    fn name(&self) -> &'static str {
        "TI MSP430"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        msp430::sweep(bytes, base, self.little_endian)
    }
}

pub struct PicIsa {
    pub little_endian: bool,
}
impl Isa for PicIsa {
    fn id(&self) -> &'static str {
        "pic"
    }
    fn name(&self) -> &'static str {
        "PIC16 (mid-range)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        pic::sweep(bytes, base, self.little_endian)
    }
}

pub struct Ia64Isa;
impl Isa for Ia64Isa {
    fn id(&self) -> &'static str {
        "ia64"
    }
    fn name(&self) -> &'static str {
        "Intel IA-64"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        ia64::sweep(bytes, base)
    }
}

pub struct Nds32Isa {
    pub little_endian: bool,
}
impl Isa for Nds32Isa {
    fn id(&self) -> &'static str {
        if self.little_endian {
            "nds32"
        } else {
            "nds32be"
        }
    }
    fn name(&self) -> &'static str {
        "Andes NDS32"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        nds32::sweep(bytes, base, self.little_endian)
    }
}

pub struct NanomipsIsa {
    pub little_endian: bool,
}
impl Isa for NanomipsIsa {
    fn id(&self) -> &'static str {
        if self.little_endian {
            "nanomips"
        } else {
            "nanomipsbe"
        }
    }
    fn name(&self) -> &'static str {
        "nanoMIPS32"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        nanomips::sweep(bytes, base, self.little_endian)
    }
}

pub struct S390xIsa;
impl Isa for S390xIsa {
    fn id(&self) -> &'static str {
        "s390x"
    }
    fn name(&self) -> &'static str {
        "IBM s390x"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        s390x::sweep(bytes, base)
    }
}

pub struct HppaIsa {
    pub little_endian: bool,
}
impl Isa for HppaIsa {
    fn id(&self) -> &'static str {
        "hppa"
    }
    fn name(&self) -> &'static str {
        "PA-RISC"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        hppa::sweep(bytes, base, self.little_endian)
    }
}

pub struct Cr16Isa {
    pub little_endian: bool,
}
impl Isa for Cr16Isa {
    fn id(&self) -> &'static str {
        "cr16"
    }
    fn name(&self) -> &'static str {
        "CR16"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        cr16::sweep(bytes, base, self.little_endian)
    }
}

pub struct M8cIsa {
    pub little_endian: bool,
}
impl Isa for M8cIsa {
    fn id(&self) -> &'static str {
        "m8c"
    }
    fn name(&self) -> &'static str {
        "M8C"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        m8c::sweep(bytes, base, self.little_endian)
    }
}

pub struct ToyIsa {
    pub little_endian: bool,
}
impl Isa for ToyIsa {
    fn id(&self) -> &'static str {
        "toy"
    }
    fn name(&self) -> &'static str {
        "Toy (Ghidra demo ISA)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        toy::sweep(bytes, base, self.little_endian)
    }
}

pub struct DataIsa;
impl Isa for DataIsa {
    fn id(&self) -> &'static str {
        "data"
    }
    fn name(&self) -> &'static str {
        "DATA (raw bytes)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        data::sweep(bytes, base)
    }
}

pub struct CrisIsa {
    pub little_endian: bool,
}
impl Isa for CrisIsa {
    fn id(&self) -> &'static str {
        "cris"
    }
    fn name(&self) -> &'static str {
        "Axis CRIS"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        cris::sweep(bytes, base, self.little_endian)
    }
}

pub struct D10vIsa {
    pub little_endian: bool,
}
impl Isa for D10vIsa {
    fn id(&self) -> &'static str {
        "d10v"
    }
    fn name(&self) -> &'static str {
        "Mitsubishi D10V"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        d10v::sweep(bytes, base, self.little_endian)
    }
}

pub struct D30vIsa {
    pub little_endian: bool,
}
impl Isa for D30vIsa {
    fn id(&self) -> &'static str {
        "d30v"
    }
    fn name(&self) -> &'static str {
        "Mitsubishi D30V"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        d30v::sweep(bytes, base, self.little_endian)
    }
}

pub struct MmixIsa;
impl Isa for MmixIsa {
    fn id(&self) -> &'static str {
        "mmix"
    }
    fn name(&self) -> &'static str {
        "MMIX (Knuth)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mmix::sweep(bytes, base, false)
    }
}

pub struct MoxieIsa;
impl Isa for MoxieIsa {
    fn id(&self) -> &'static str {
        "moxie"
    }
    fn name(&self) -> &'static str {
        "Moxie (Red Hat)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        moxie::sweep(bytes, base, false)
    }
}

pub struct SpuIsa;
impl Isa for SpuIsa {
    fn id(&self) -> &'static str {
        "spu"
    }
    fn name(&self) -> &'static str {
        "Cell SPU"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        spu::sweep(bytes, base, false)
    }
}

pub struct H8300Isa {
    pub little_endian: bool,
}
impl Isa for H8300Isa {
    fn id(&self) -> &'static str {
        "h8300"
    }
    fn name(&self) -> &'static str {
        "Renesas H8/300"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        h8300::sweep(bytes, base, self.little_endian)
    }
}

pub struct M32rIsa {
    pub little_endian: bool,
}
impl Isa for M32rIsa {
    fn id(&self) -> &'static str {
        "m32r"
    }
    fn name(&self) -> &'static str {
        "M32R"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        m32r::sweep(bytes, base, self.little_endian)
    }
}

pub struct Mn10200Isa {
    pub little_endian: bool,
}
impl Isa for Mn10200Isa {
    fn id(&self) -> &'static str {
        "mn10200"
    }
    fn name(&self) -> &'static str {
        "Panasonic MN10200"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mn10200::sweep(bytes, base, self.little_endian)
    }
}

pub struct Mn10300Isa {
    pub little_endian: bool,
}
impl Isa for Mn10300Isa {
    fn id(&self) -> &'static str {
        "mn10300"
    }
    fn name(&self) -> &'static str {
        "Panasonic MN10300"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mn10300::sweep(bytes, base, self.little_endian)
    }
}

pub struct Xstormy16Isa {
    pub little_endian: bool,
}
impl Isa for Xstormy16Isa {
    fn id(&self) -> &'static str {
        "xstormy16"
    }
    fn name(&self) -> &'static str {
        "Sanyo XSTORMY16"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        xstormy16::sweep(bytes, base, self.little_endian)
    }
}

pub struct Fr30Isa {
    pub little_endian: bool,
}
impl Isa for Fr30Isa {
    fn id(&self) -> &'static str {
        "fr30"
    }
    fn name(&self) -> &'static str {
        "Fujitsu FR30"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        fr30::sweep(bytes, base, self.little_endian)
    }
}

pub struct FrvIsa {
    pub little_endian: bool,
}
impl Isa for FrvIsa {
    fn id(&self) -> &'static str {
        "frv"
    }
    fn name(&self) -> &'static str {
        "Fujitsu FR-V"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        frv::sweep(bytes, base, self.little_endian)
    }
}

pub struct MicroblazeIsa {
    pub little_endian: bool,
}
impl Isa for MicroblazeIsa {
    fn id(&self) -> &'static str {
        "microblaze"
    }
    fn name(&self) -> &'static str {
        "Xilinx MicroBlaze"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        microblaze::sweep(bytes, base, self.little_endian)
    }
}

pub struct PruIsa {
    pub little_endian: bool,
}
impl Isa for PruIsa {
    fn id(&self) -> &'static str {
        "pru"
    }
    fn name(&self) -> &'static str {
        "TI PRU"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        pru::sweep(bytes, base, self.little_endian)
    }
}

pub struct ScoreIsa {
    pub little_endian: bool,
}
impl Isa for ScoreIsa {
    fn id(&self) -> &'static str {
        "score"
    }
    fn name(&self) -> &'static str {
        "Sunplus S+CORE"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        score::sweep(bytes, base, self.little_endian)
    }
}

pub struct DlxIsa {
    pub little_endian: bool,
}
impl Isa for DlxIsa {
    fn id(&self) -> &'static str {
        "dlx"
    }
    fn name(&self) -> &'static str {
        "DLX"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        dlx::sweep(bytes, base, self.little_endian)
    }
}

pub struct I860Isa {
    pub little_endian: bool,
}
impl Isa for I860Isa {
    fn id(&self) -> &'static str {
        "i860"
    }
    fn name(&self) -> &'static str {
        "Intel i860"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        i860::sweep(bytes, base, self.little_endian)
    }
}

pub struct Lm32Isa {
    pub little_endian: bool,
}
impl Isa for Lm32Isa {
    fn id(&self) -> &'static str {
        "lm32"
    }
    fn name(&self) -> &'static str {
        "Lattice LM32"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        lm32::sweep(bytes, base, self.little_endian)
    }
}

pub struct M32cIsa;
impl Isa for M32cIsa {
    fn id(&self) -> &'static str {
        "m32c"
    }
    fn name(&self) -> &'static str {
        "Renesas M32C"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        m32c::sweep(bytes, base, true)
    }
}

pub struct McoreIsa {
    pub little_endian: bool,
}
impl Isa for McoreIsa {
    fn id(&self) -> &'static str {
        "mcore"
    }
    fn name(&self) -> &'static str {
        "Motorola M*Core"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mcore::sweep(bytes, base, self.little_endian)
    }
}

pub struct Nios2Isa {
    pub little_endian: bool,
}
impl Isa for Nios2Isa {
    fn id(&self) -> &'static str {
        "nios2"
    }
    fn name(&self) -> &'static str {
        "Altera Nios II"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        nios2::sweep(bytes, base, self.little_endian)
    }
}

pub struct PjIsa;
impl Isa for PjIsa {
    fn id(&self) -> &'static str {
        "pj"
    }
    fn name(&self) -> &'static str {
        "picoJava (PJ)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        pj::sweep(bytes, base, false)
    }
}

pub struct Rl78Isa;
impl Isa for Rl78Isa {
    fn id(&self) -> &'static str {
        "rl78"
    }
    fn name(&self) -> &'static str {
        "Renesas RL78"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        rl78::sweep(bytes, base, true)
    }
}

pub struct RxIsa;
impl Isa for RxIsa {
    fn id(&self) -> &'static str {
        "rx"
    }
    fn name(&self) -> &'static str {
        "Renesas RX"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        rx::sweep(bytes, base, true)
    }
}

pub struct TilegxIsa {
    pub little_endian: bool,
}
impl Isa for TilegxIsa {
    fn id(&self) -> &'static str {
        "tilegx"
    }
    fn name(&self) -> &'static str {
        "Tilera TILE-Gx"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        tilegx::sweep(bytes, base, self.little_endian)
    }
}

pub struct W65Isa {
    pub little_endian: bool,
}
impl Isa for W65Isa {
    fn id(&self) -> &'static str {
        "w65"
    }
    fn name(&self) -> &'static str {
        "WDC 65C816"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        w65::sweep(bytes, base, self.little_endian)
    }
}

pub struct Xc16xIsa {
    pub little_endian: bool,
}
impl Isa for Xc16xIsa {
    fn id(&self) -> &'static str {
        "xc16x"
    }
    fn name(&self) -> &'static str {
        "Infineon XC16X"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        xc16x::sweep(bytes, base, self.little_endian)
    }
}

pub struct Z8kIsa {
    pub little_endian: bool,
}
impl Isa for Z8kIsa {
    fn id(&self) -> &'static str {
        "z8k"
    }
    fn name(&self) -> &'static str {
        "Zilog Z8K"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        z8k::sweep(bytes, base, self.little_endian)
    }
}

pub struct Iq2000Isa {
    pub little_endian: bool,
}
impl Isa for Iq2000Isa {
    fn id(&self) -> &'static str {
        "iq2000"
    }
    fn name(&self) -> &'static str {
        "Vitesse IQ2000"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        iq2000::sweep(bytes, base, self.little_endian)
    }
}

pub struct MtIsa {
    pub little_endian: bool,
}
impl Isa for MtIsa {
    fn id(&self) -> &'static str {
        "mt"
    }
    fn name(&self) -> &'static str {
        "Morpho MT"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mt::sweep(bytes, base, self.little_endian)
    }
}

pub struct WasmIsa;
impl Isa for WasmIsa {
    fn id(&self) -> &'static str {
        "wasm"
    }
    fn name(&self) -> &'static str {
        "WebAssembly"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        wasm::sweep(bytes, base)
    }
}

pub struct Ip2kIsa {
    pub little_endian: bool,
}
impl Isa for Ip2kIsa {
    fn id(&self) -> &'static str {
        "ip2k"
    }
    fn name(&self) -> &'static str {
        "Ubicom IP2000"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        ip2k::sweep(bytes, base, self.little_endian)
    }
}

pub struct MepIsa {
    pub little_endian: bool,
}
impl Isa for MepIsa {
    fn id(&self) -> &'static str {
        "mep"
    }
    fn name(&self) -> &'static str {
        "Toshiba MeP"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mep::sweep(bytes, base, self.little_endian)
    }
}

pub struct Or1kIsa {
    pub little_endian: bool,
}
impl Isa for Or1kIsa {
    fn id(&self) -> &'static str {
        "or1k"
    }
    fn name(&self) -> &'static str {
        "OpenRISC 1000"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        or1k::sweep(bytes, base, self.little_endian)
    }
}

pub struct Sm83Isa;
impl Isa for Sm83Isa {
    fn id(&self) -> &'static str {
        "sm83"
    }
    fn name(&self) -> &'static str {
        "Sharp SM83 (Game Boy)"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        sm83::sweep(bytes, base)
    }
}

pub struct Tic54xIsa;
impl Isa for Tic54xIsa {
    fn id(&self) -> &'static str {
        "tic54x"
    }
    fn name(&self) -> &'static str {
        "TI TMS320C54x"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        tic54x::sweep(bytes, base, true)
    }
}

pub struct HexagonIsa {
    pub little_endian: bool,
}
impl Isa for HexagonIsa {
    fn id(&self) -> &'static str {
        "hexagon"
    }
    fn name(&self) -> &'static str {
        "Qualcomm Hexagon"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        hexagon::sweep(bytes, base, self.little_endian)
    }
}

pub struct ArcIsa {
    pub little_endian: bool,
}
impl Isa for ArcIsa {
    fn id(&self) -> &'static str {
        "arc"
    }
    fn name(&self) -> &'static str {
        "ARC"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        arc::sweep(bytes, base, self.little_endian)
    }
}

pub struct XtensaIsa {
    pub little_endian: bool,
}
impl Isa for XtensaIsa {
    fn id(&self) -> &'static str {
        "xtensa"
    }
    fn name(&self) -> &'static str {
        "Xtensa"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        xtensa::sweep(bytes, base, self.little_endian)
    }
}

pub struct M16cIsa;
impl Isa for M16cIsa {
    fn id(&self) -> &'static str {
        "m16c"
    }
    fn name(&self) -> &'static str {
        "Renesas M16C"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        m16c::sweep(bytes, base, true)
    }
}

pub struct V850Isa;
impl Isa for V850Isa {
    fn id(&self) -> &'static str {
        "v850"
    }
    fn name(&self) -> &'static str {
        "Renesas V850"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        v850::sweep(bytes, base, true)
    }
}

pub struct TricoreIsa;
impl Isa for TricoreIsa {
    fn id(&self) -> &'static str {
        "tricore"
    }
    fn name(&self) -> &'static str {
        "Infineon TriCore"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        tricore::sweep(bytes, base, true)
    }
}

pub struct MipsxIsa {
    pub little_endian: bool,
}
impl Isa for MipsxIsa {
    fn id(&self) -> &'static str {
        "mipsx"
    }
    fn name(&self) -> &'static str {
        "MIPS-X"
    }
    fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
        mipsx::sweep(bytes, base, self.little_endian)
    }
}

/// Every registered ISA, by registry id. All registered ISAs have decoders.
pub fn by_id(id: &str) -> Option<Box<dyn Isa>> {
    match id {
        "cil" | "msil" | "dotnet" => Some(Box::new(CilIsa)),
        "jvm" | "java" => Some(Box::new(JvmIsa)),
        "x86_64" => Some(Box::new(X86_64Isa)),
        // i386 rides the x86-64 decoder (common instructions line up;
        // 32-bit-only encodings like inc/dec reg differ - see README).
        "i386" | "i486" | "i586" | "pentium" => Some(Box::new(X86_64Isa)),
        "i8086" | "8086" => Some(Box::new(I8086Isa)),
        "aarch64" => Some(Box::new(AArch64Isa {
            little_endian: true,
        })),
        "aarch64be" => Some(Box::new(AArch64Isa {
            little_endian: false,
        })),
        "aarch32" | "arm" => Some(Box::new(Arm32Isa {
            little_endian: true,
        })),
        "aarch32be" => Some(Box::new(Arm32Isa {
            little_endian: false,
        })),
        "rv64" | "riscv64" => Some(Box::new(RiscvIsa { is64: true })),
        "rv32" | "riscv32" => Some(Box::new(RiscvIsa { is64: false })),
        "mips" | "mipsel" => Some(Box::new(MipsIsa {
            little_endian: true,
        })),
        "mipsbe" | "mips64" => Some(Box::new(MipsIsa {
            little_endian: false,
        })),
        "mips16" | "mips16e" => Some(Box::new(Mips16Isa {
            little_endian: true,
        })),
        "mips16be" => Some(Box::new(Mips16Isa {
            little_endian: false,
        })),
        "micromips" => Some(Box::new(MicromipsIsa {
            little_endian: true,
        })),
        "micromipsbe" => Some(Box::new(MicromipsIsa {
            little_endian: false,
        })),
        "mdmx" => Some(Box::new(MdmxIsa {
            little_endian: true,
        })),
        "mdmxbe" => Some(Box::new(MdmxIsa {
            little_endian: false,
        })),
        "mipsdsp" => Some(Box::new(MipsDspIsa {
            little_endian: true,
        })),
        "mipsdspbe" => Some(Box::new(MipsDspIsa {
            little_endian: false,
        })),
        "vax" => Some(Box::new(VaxIsa)),
        "ppc" | "ppc32" => Some(Box::new(PpcIsa {
            little_endian: false,
        })),
        "ppc64" => Some(Box::new(PpcIsa {
            little_endian: false,
        })),
        "ppc32le" => Some(Box::new(PpcIsa {
            little_endian: true,
        })),
        "ppc64le" => Some(Box::new(PpcIsa {
            little_endian: true,
        })),
        "sh4" | "superh" | "superh4" | "sh" => Some(Box::new(Sh4Isa)),
        "avr8" | "atmel" | "avr" => Some(Box::new(Avr8Isa)),
        "mc68k" | "68000" | "m68k" | "coldfire" => Some(Box::new(M68kIsa {
            little_endian: false,
        })),
        "pdp11" => Some(Box::new(Pdp11Isa)),
        "vb_pcode" | "vb6" | "vb5" => Some(Box::new(VbPCodeIsa)),
        "loongarch64" => Some(Box::new(LoongArchIsa {
            little_endian: true,
            is64: true,
        })),
        "loongarch32" => Some(Box::new(LoongArchIsa {
            little_endian: true,
            is64: false,
        })),
        "nds32" => Some(Box::new(Nds32Isa {
            little_endian: true,
        })),
        "nds32be" => Some(Box::new(Nds32Isa {
            little_endian: false,
        })),
        "nanomips" => Some(Box::new(NanomipsIsa {
            little_endian: true,
        })),
        "nanomipsbe" => Some(Box::new(NanomipsIsa {
            little_endian: false,
        })),
        "s390x" => Some(Box::new(S390xIsa)),
        "ia64" => Some(Box::new(Ia64Isa)),
        "sparc" | "sparc32" => Some(Box::new(SparcIsa {
            little_endian: false,
            is64: false,
        })),
        "sparc64" => Some(Box::new(SparcIsa {
            little_endian: false,
            is64: true,
        })),
        "alpha" => Some(Box::new(AlphaIsa {
            little_endian: true,
        })),
        "hppa" | "parisc" | "pa-risc" => Some(Box::new(HppaIsa {
            little_endian: false,
        })),
        "arc" => Some(Box::new(ArcIsa {
            little_endian: true,
        })),
        "xtensa" => Some(Box::new(XtensaIsa {
            little_endian: true,
        })),
        "mipsx" | "mips-x" => Some(Box::new(MipsxIsa {
            little_endian: false,
        })),
        // The rest of Ghidra's processor list.
        "6502" => Some(Box::new(M6502Isa)),
        "6800" | "mc6800" => Some(Box::new(M6800Isa)),
        "8048" => Some(Box::new(I8048Isa)),
        "8051" => Some(Box::new(I8051Isa)),
        "8085" => Some(Box::new(I8085Isa)),
        "bpf" | "ebpf" => Some(Box::new(BpfIsa {
            little_endian: true,
        })),
        "cp1600" => Some(Box::new(Cp1600Isa {
            little_endian: true,
        })),
        "cr16" => Some(Box::new(Cr16Isa {
            little_endian: true,
        })),
        "dalvik" => Some(Box::new(DalvikIsa)),
        "hcs08" => Some(Box::new(Hcs08Isa)),
        "hcs12" => Some(Box::new(Hcs12Isa)),
        "hexagon" => Some(Box::new(HexagonIsa {
            little_endian: true,
        })),
        "m16c" => Some(Box::new(M16cIsa)),
        "m8c" => Some(Box::new(M8cIsa {
            little_endian: false,
        })),
        "mcs96" => Some(Box::new(Mcs96Isa)),
        "pic" => Some(Box::new(PicIsa {
            little_endian: true,
        })),
        "msp430" => Some(Box::new(Msp430Isa {
            little_endian: true,
        })),
        "toy" => Some(Box::new(ToyIsa {
            little_endian: true,
        })),
        "v850" => Some(Box::new(V850Isa)),
        "z80" => Some(Box::new(Z80Isa)),
        "tricore" => Some(Box::new(TricoreIsa)),
        "data" => Some(Box::new(DataIsa)),
        "cris" => Some(Box::new(CrisIsa {
            little_endian: true,
        })),
        "d10v" => Some(Box::new(D10vIsa {
            little_endian: true,
        })),
        "d30v" => Some(Box::new(D30vIsa {
            little_endian: true,
        })),
        "mmix" => Some(Box::new(MmixIsa)),
        "moxie" => Some(Box::new(MoxieIsa)),
        "spu" => Some(Box::new(SpuIsa)),
        "h8300" => Some(Box::new(H8300Isa {
            little_endian: false,
        })),
        "m32r" => Some(Box::new(M32rIsa {
            little_endian: false,
        })),
        "mn10200" => Some(Box::new(Mn10200Isa {
            little_endian: true,
        })),
        "mn10300" => Some(Box::new(Mn10300Isa {
            little_endian: true,
        })),
        "xstormy16" => Some(Box::new(Xstormy16Isa {
            little_endian: true,
        })),
        "fr30" => Some(Box::new(Fr30Isa {
            little_endian: false,
        })),
        "frv" => Some(Box::new(FrvIsa {
            little_endian: false,
        })),
        "microblaze" => Some(Box::new(MicroblazeIsa {
            little_endian: false,
        })),
        "pru" => Some(Box::new(PruIsa {
            little_endian: true,
        })),
        "score" => Some(Box::new(ScoreIsa {
            little_endian: true,
        })),
        "dlx" => Some(Box::new(DlxIsa {
            little_endian: false,
        })),
        "i860" => Some(Box::new(I860Isa {
            little_endian: true,
        })),
        "lm32" => Some(Box::new(Lm32Isa {
            little_endian: false,
        })),
        "m32c" => Some(Box::new(M32cIsa)),
        "mcore" => Some(Box::new(McoreIsa {
            little_endian: false,
        })),
        "nios2" => Some(Box::new(Nios2Isa {
            little_endian: true,
        })),
        "pj" => Some(Box::new(PjIsa)),
        "rl78" => Some(Box::new(Rl78Isa)),
        "rx" => Some(Box::new(RxIsa)),
        "tilegx" => Some(Box::new(TilegxIsa {
            little_endian: true,
        })),
        "w65" => Some(Box::new(W65Isa {
            little_endian: true,
        })),
        "xc16x" => Some(Box::new(Xc16xIsa {
            little_endian: true,
        })),
        "z8k" => Some(Box::new(Z8kIsa {
            little_endian: false,
        })),
        "iq2000" => Some(Box::new(Iq2000Isa {
            little_endian: false,
        })),
        "mt" => Some(Box::new(MtIsa {
            little_endian: false,
        })),
        "wasm" => Some(Box::new(WasmIsa)),
        "ip2k" => Some(Box::new(Ip2kIsa {
            little_endian: false,
        })),
        "mep" => Some(Box::new(MepIsa {
            little_endian: false,
        })),
        "or1k" | "openrisc" | "or1k32" => Some(Box::new(Or1kIsa {
            little_endian: false,
        })),
        "sm83" | "gb" | "lr35902" => Some(Box::new(Sm83Isa)),
        "tic54x" => Some(Box::new(Tic54xIsa)),
        _ => None,
    }
}

pub fn for_database(db: &crate::model::Database) -> Box<dyn Isa> {
    by_id(&db.isa).unwrap_or_else(|| Box::new(X86_64Isa))
}

/// (registry id, human name) for every registered ISA. All registered
/// ISAs have decoders.
pub fn names() -> Vec<(&'static str, &'static str)> {
    vec![
        ("x86_64", "MetaPC (x86-64)"),
        ("i386", "Intel 80386 (rides x86 decoder)"),
        ("i8086", "Intel 8086"),
        ("aarch64", "ARM AArch64 (little-endian)"),
        ("aarch64be", "ARM AArch64 (big-endian)"),
        ("aarch32", "ARM AArch32"),
        ("aarch32be", "ARM AArch32 BE"),
        ("rv64", "RISC-V 64"),
        ("rv32", "RISC-V 32"),
        ("loongarch64", "LoongArch64"),
        ("loongarch32", "LoongArch32"),
        ("nds32", "Andes NDS32"),
        ("nds32be", "Andes NDS32 (big-endian)"),
        ("nanomips", "nanoMIPS32"),
        ("nanomipsbe", "nanoMIPS32 (big-endian)"),
        ("mips", "MIPS (little-endian)"),
        ("mipsbe", "MIPS (big-endian)"),
        ("mips16", "MIPS16e"),
        ("mips16be", "MIPS16e (big-endian)"),
        ("micromips", "microMIPS32"),
        ("micromipsbe", "microMIPS32 (big-endian)"),
        ("mdmx", "MIPS MDMX (MadMax)"),
        ("mdmxbe", "MIPS MDMX (MadMax, big-endian)"),
        ("mipsdsp", "MIPS32 DSP ASE"),
        ("mipsdspbe", "MIPS32 DSP ASE (big-endian)"),
        ("vax", "DEC VAX"),
        ("ppc32", "PowerPC 32 (ELFv1)"),
        ("ppc64", "PowerPC64 (ELFv1)"),
        ("ppc32le", "PowerPC 32 LE"),
        ("ppc64le", "PowerPC64 (ELFv2)"),
        ("s390x", "IBM s390x"),
        ("score", "Sunplus S+CORE"),
        ("pru", "TI PRU"),
        ("alpha", "DEC Alpha"),
        ("hppa", "PA-RISC"),
        ("pdp11", "PDP-11"),
        ("vb_pcode", "VB5/VB6 P-Code"),
        ("arc", "ARC"),
        ("sh4", "SuperH4"),
        ("avr8", "AVR8 (Atmel)"),
        ("xtensa", "Xtensa"),
        ("mc68k", "MC68000"),
        ("ia64", "Intel IA-64"),
        ("sparc", "SPARC"),
        ("sparc64", "SPARC64"),
        ("spu", "Cell SPU"),
        ("6502", "MOS 6502"),
        ("6800", "Motorola 6800"),
        ("8048", "Intel 8048"),
        ("8051", "Intel 8051"),
        ("8085", "Intel 8085"),
        ("bpf", "BPF/eBPF"),
        ("cp1600", "CP-1600 (CP1610)"),
        ("cr16", "CR16"),
        ("cris", "Axis CRIS"),
        ("dalvik", "Dalvik bytecode"),
        ("d10v", "Mitsubishi D10V"),
        ("d30v", "Mitsubishi D30V"),
        ("fr30", "Fujitsu FR30"),
        ("frv", "Fujitsu FR-V"),
        ("h8300", "Renesas H8/300"),
        ("hcs08", "HCS08"),
        ("hcs12", "HCS12"),
        ("hexagon", "Qualcomm Hexagon"),
        ("cil", "CIL (ECMA-335)"),
        ("jvm", "JVM bytecode"),
        ("m16c", "Renesas M16C"),
        ("microblaze", "Xilinx MicroBlaze"),
        ("m8c", "M8C"),
        ("m32r", "M32R"),
        ("mmix", "MMIX (Knuth)"),
        ("mn10200", "Panasonic MN10200"),
        ("mn10300", "Panasonic MN10300"),
        ("moxie", "Moxie (Red Hat)"),
        ("mcs96", "MCS-96"),
        ("pic", "PIC16 (mid-range)"),
        ("msp430", "TI MSP430"),
        ("toy", "Toy (Ghidra demo ISA)"),
        ("v850", "Renesas V850"),
        ("z80", "Z80"),
        ("tricore", "Infineon TriCore"),
        ("data", "DATA (raw bytes)"),
        ("xstormy16", "Sanyo XSTORMY16"),
        ("dlx", "DLX"),
        ("i860", "Intel i860"),
        ("lm32", "Lattice LM32"),
        ("m32c", "Renesas M32C"),
        ("mcore", "Motorola M*Core"),
        ("nios2", "Altera Nios II"),
        ("pj", "picoJava (PJ)"),
        ("rl78", "Renesas RL78"),
        ("rx", "Renesas RX"),
        ("tilegx", "Tilera TILE-Gx"),
        ("w65", "WDC 65C816"),
        ("xc16x", "Infineon XC16X"),
        ("z8k", "Zilog Z8K"),
        ("iq2000", "Vitesse IQ2000"),
        ("mt", "Morpho MT"),
        ("wasm", "WebAssembly"),
        ("ip2k", "Ubicom IP2000"),
        ("mep", "Toshiba MeP"),
        ("or1k", "OpenRISC 1000"),
        ("sm83", "Sharp SM83 (Game Boy)"),
        ("tic54x", "TI TMS320C54x"),
        ("mipsx", "MIPS-X"),
    ]
}
