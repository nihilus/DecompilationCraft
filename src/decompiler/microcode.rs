//! Hex-Rays-inspired typed microcode engine over DecompilationCraft's IR.
//!
//! This is an original Rust microcode layer built on top of our `IrFunction`,
//! not Hex-Rays' proprietary C++ implementation. It mirrors the *shapes* of
//! the IDA 9.x SDK headers (cited below) and the Snowman sized-term invariants
//! (`docs/RETDEC_SNOWMAN.md` §8 rank #0b, §5): every operand carries an
//! explicit byte size and signedness, locations are typed bit-slices with
//! overlap identity, blocks form a CFG with predecessor/successor edges, and
//! reaching definitions / liveness / propagation / algebraic simplification /
//! dead-code elimination run iteratively to a bounded fixpoint.
//!
//! SDK concepts mirrored (all line numbers in `~/sdks/ida-sdk-9x/src/include`):
//! `hexrays.hpp:625` `enum mcode_t`, `:2477` `mopt_t`, `:2676` `mop_t`
//! (`t`, `size`, value union), `:3791` `minsn_t` (`opcode`, `ea`, `l/r/d`),
//! `:4420` `mblock_t` (`predset`/`succset`, `head`/`tail`, `start`/`end`),
//! `:5278` `mba_t` (`natural` blocks, `maturity`), `:8047` `cfunc_t`
//! (`entry_ea`, `mba`, ctree `body` — no ctree generation here);
//! `ua.hpp:231` `dt_byte`/`dt_word`/`dt_dword`/`dt_qword` (explicit operand
//! widths). There is no `microcode.hpp` in IDA 9.x: `mcode_t`/`mop_t`/
//! `minsn_t` live in `hexrays.hpp`.
//!
//! Coverage (vs `hexrays.hpp:625` `mcode_t` = 73 slots 0x00..0x48): 63 slots
//! are emitted directly as numeric codes. `Mcode` carries 52 SDK opcodes
//! directly (including the 0x08..0x0B extend/part, 0x19..0x1F carry/flag,
//! 0x2A/0x35..0x3E control/stack/external and 0x3F..0x48 FP groups); `Cmp`
//! expands to the `m_setcc` range 0x20..0x29, and a constant `Mov` emits
//! `m_ldc` 0x03. The ten `m_jnz`..`m_jle` slots (0x2B..0x34) are covered
//! semantically by `Cmp`+`Jcnd` rather than duplicated as variants, so no
//! distinct numeric 0x2B..0x34 code is emitted. `MopKind` covers SDK
//! `mop_r`/`mop_S`/`mop_v`/`mop_l` via typed bit-slice [`Loc`]s, `mop_n`
//! [`MopKind::Const`], `mop_str` [`MopKind::Str`], `mop_a`
//! [`MopKind::Addr`], `mop_c` [`MopKind::Cases`] (for `m_jtbl`) and one
//! fallback [`MopKind::Expr`] placeholder; nested `mop_d`/`mop_f`/`mop_h`/
//! `mop_fn`/`mop_p`/`mop_sc` operands are not modelled yet.
//!
//! Analysis/optimizer: dominance, reaching definitions, liveness, and
//! natural-loop discovery (`find_loops`/`back_edges`, one loop per
//! dominator back edge); the optimizer keeps loop-carried definitions and
//! only folds a `Phi` to a constant when every arm agrees. `lift_ir` lowers
//! `IrStmt::Switch` as the compare chain (existing CFG/shim behaviour);
//! [`make_jtbl`] builds the SDK `m_jtbl` form and [`wire_encode`] emits it.
//!
//! Residuals: no `cfunc_t` ctree / C AST generation, conservative full-memory
//! aliasing at stores and calls, no microcode→C decompilation (the existing
//! IR lifter remains the C-pseudocode path), no lvar/use-def chain API
//! beyond `Minst::uses`/`defs` and `reaching_definitions`, and the Wine
//! shim parses only `z`/`r`/`n`/`m` operand tokens (additive `s`/`a`/`l`/`c`
//! tokens are ignored and become `mop_z`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::ir::{BinOp, IrExpr, IrFunction, IrStmt, IrType, IrValue, UnOp};

pub use super::cfg::LoopInfo;

/// Dataflow clobber sentinels (distinct from any real temporary id).
const CLOBBER_MEM_ID: u32 = u32::MAX;
const CLOBBER_REGS_ID: u32 = u32::MAX - 1;

/// Maximum number of optimizer iterations. Every analysis and transform is
/// deterministic; the loop stops on the first iteration with no change.
pub const MAX_ITERATIONS: usize = 16;

/// First synthetic temp register number, disjoint from the canonical physical
/// register numbers (0..99) used by [`reg_location`].
pub const FIRST_TEMP: u32 = 1000;

// ---- Data model -----------------------------------------------------------

/// Core microcode opcodes (subset of `hexrays.hpp:625 enum mcode_t`).
/// `Lnot` is `m_lnot` (0x06); `Not` is `m_bnot` (0x07). `Cmp` is our
/// comparison node whose wire encoding expands to the SDK `m_setcc` range
/// (0x20..0x29); `Phi` is an SSA join node we carry for dataflow and the SDK
/// `mcode_t` has no `m_phi` (m_max=0x49), so wire export skips `Phi` (see
/// `plugins::encode_microcode_ir_optimized`).
///
/// The SDK conditional jumps `m_jnz`..`m_jle` (0x2B..0x34) are deliberately
/// not duplicated: our `Cmp` + `Jcnd` pair carries the same predicate and
/// target, and wire export emits the matching `m_setcc` + `m_jcnd`. All other
/// integer/control/stack/FP opcodes have a variant with their numeric SDK
/// `mcode_t` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Mcode {
    Mov,
    Neg,
    Not,
    Lnot,
    Xds,
    Xdu,
    Low,
    High,
    Add,
    Sub,
    Mul,
    Udiv,
    Sdiv,
    Umod,
    Smod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Cfadd,
    Ofadd,
    Cfshl,
    Cfshr,
    Sets,
    Seto,
    Setp,
    Ldx,
    Stx,
    Cmp,
    Jcnd,
    Jtbl,
    Ijmp,
    Goto,
    Call,
    Icall,
    Ret,
    Push,
    Pop,
    Und,
    Ext,
    F2i,
    F2u,
    I2f,
    U2f,
    F2f,
    Fneg,
    Fadd,
    Fsub,
    Fmul,
    Fdiv,
    Phi,
    Nop,
}

impl Mcode {
    /// Numeric `hexrays.hpp:625` `mcode_t` value, or `None` for `Cmp`
    /// (wire-expanded to `m_setcc`) and `Phi` (not present in the SDK enum).
    pub fn mcode_t(self) -> Option<u32> {
        match self {
            Mcode::Nop => Some(0x00),
            Mcode::Stx => Some(0x01),
            Mcode::Ldx => Some(0x02),
            Mcode::Mov => Some(0x04),
            Mcode::Neg => Some(0x05),
            Mcode::Lnot => Some(0x06),
            Mcode::Not => Some(0x07),
            Mcode::Xds => Some(0x08),
            Mcode::Xdu => Some(0x09),
            Mcode::Low => Some(0x0A),
            Mcode::High => Some(0x0B),
            Mcode::Add => Some(0x0C),
            Mcode::Sub => Some(0x0D),
            Mcode::Mul => Some(0x0E),
            Mcode::Udiv => Some(0x0F),
            Mcode::Sdiv => Some(0x10),
            Mcode::Umod => Some(0x11),
            Mcode::Smod => Some(0x12),
            Mcode::Or => Some(0x13),
            Mcode::And => Some(0x14),
            Mcode::Xor => Some(0x15),
            Mcode::Shl => Some(0x16),
            Mcode::Shr => Some(0x17),
            Mcode::Sar => Some(0x18),
            Mcode::Cfadd => Some(0x19),
            Mcode::Ofadd => Some(0x1A),
            Mcode::Cfshl => Some(0x1B),
            Mcode::Cfshr => Some(0x1C),
            Mcode::Sets => Some(0x1D),
            Mcode::Seto => Some(0x1E),
            Mcode::Setp => Some(0x1F),
            Mcode::Jcnd => Some(0x2A),
            Mcode::Jtbl => Some(0x35),
            Mcode::Ijmp => Some(0x36),
            Mcode::Goto => Some(0x37),
            Mcode::Call => Some(0x38),
            Mcode::Icall => Some(0x39),
            Mcode::Ret => Some(0x3A),
            Mcode::Push => Some(0x3B),
            Mcode::Pop => Some(0x3C),
            Mcode::Und => Some(0x3D),
            Mcode::Ext => Some(0x3E),
            Mcode::F2i => Some(0x3F),
            Mcode::F2u => Some(0x40),
            Mcode::I2f => Some(0x41),
            Mcode::U2f => Some(0x42),
            Mcode::F2f => Some(0x43),
            Mcode::Fneg => Some(0x44),
            Mcode::Fadd => Some(0x45),
            Mcode::Fsub => Some(0x46),
            Mcode::Fmul => Some(0x47),
            Mcode::Fdiv => Some(0x48),
            Mcode::Cmp | Mcode::Phi => None,
        }
    }

    pub fn is_binary(self) -> bool {
        matches!(
            self,
            Mcode::Add
                | Mcode::Sub
                | Mcode::Mul
                | Mcode::Udiv
                | Mcode::Sdiv
                | Mcode::Umod
                | Mcode::Smod
                | Mcode::And
                | Mcode::Or
                | Mcode::Xor
                | Mcode::Shl
                | Mcode::Shr
                | Mcode::Sar
                | Mcode::Cfadd
                | Mcode::Ofadd
                | Mcode::Cfshl
                | Mcode::Cfshr
                | Mcode::Seto
                | Mcode::Setp
                | Mcode::Fadd
                | Mcode::Fsub
                | Mcode::Fmul
                | Mcode::Fdiv
        )
    }

    pub fn is_unary(self) -> bool {
        matches!(
            self,
            Mcode::Neg
                | Mcode::Not
                | Mcode::Lnot
                | Mcode::Xds
                | Mcode::Xdu
                | Mcode::Low
                | Mcode::High
                | Mcode::Sets
                | Mcode::Fneg
                | Mcode::F2i
                | Mcode::F2u
                | Mcode::I2f
                | Mcode::U2f
                | Mcode::F2f
        )
    }

    /// Pure instructions may be deleted when their destination is dead.
    /// Stores, calls, returns, control transfers, stack operations and
    /// external instructions have side effects.
    pub fn is_pure(self) -> bool {
        matches!(
            self,
            Mcode::Mov
                | Mcode::Neg
                | Mcode::Not
                | Mcode::Lnot
                | Mcode::Xds
                | Mcode::Xdu
                | Mcode::Low
                | Mcode::High
                | Mcode::Add
                | Mcode::Sub
                | Mcode::Mul
                | Mcode::Udiv
                | Mcode::Sdiv
                | Mcode::Umod
                | Mcode::Smod
                | Mcode::And
                | Mcode::Or
                | Mcode::Xor
                | Mcode::Shl
                | Mcode::Shr
                | Mcode::Sar
                | Mcode::Cfadd
                | Mcode::Ofadd
                | Mcode::Cfshl
                | Mcode::Cfshr
                | Mcode::Sets
                | Mcode::Seto
                | Mcode::Setp
                | Mcode::Ldx
                | Mcode::Cmp
                | Mcode::Und
                | Mcode::F2i
                | Mcode::F2u
                | Mcode::I2f
                | Mcode::U2f
                | Mcode::F2f
                | Mcode::Fneg
                | Mcode::Fadd
                | Mcode::Fsub
                | Mcode::Fmul
                | Mcode::Fdiv
                | Mcode::Phi
                | Mcode::Nop
        )
    }
}

/// Comparison predicates carried by `Mcode::Cmp` as a 1-byte `Const`.
/// The numeric values map to `m_setnz`/`m_setz`/`m_setl`.. in
/// `hexrays.hpp:641-671`, in the same order as `plugins::mc_binop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CmpPred {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Ult,
    Ule,
    Ugt,
    Uge,
}

impl CmpPred {
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Eq),
            1 => Some(Self::Ne),
            2 => Some(Self::Lt),
            3 => Some(Self::Le),
            4 => Some(Self::Gt),
            5 => Some(Self::Ge),
            6 => Some(Self::Ult),
            7 => Some(Self::Ule),
            8 => Some(Self::Ugt),
            9 => Some(Self::Uge),
            _ => None,
        }
    }

    pub fn code(self) -> u64 {
        match self {
            Self::Eq => 0,
            Self::Ne => 1,
            Self::Lt => 2,
            Self::Le => 3,
            Self::Gt => 4,
            Self::Ge => 5,
            Self::Ult => 6,
            Self::Ule => 7,
            Self::Ugt => 8,
            Self::Uge => 9,
        }
    }

    /// Numeric `mcode_t` for the corresponding `m_setcc` value instruction.
    pub fn setcc_mcode(self) -> u32 {
        match self {
            Self::Eq => 0x21,
            Self::Ne => 0x20,
            Self::Lt => 0x28,
            Self::Le => 0x29,
            Self::Gt => 0x26,
            Self::Ge => 0x27,
            Self::Ult => 0x23,
            Self::Ule => 0x25,
            Self::Ugt => 0x24,
            Self::Uge => 0x22,
        }
    }

    pub fn eval(self, lhs: u64, rhs: u64) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Ult => lhs < rhs,
            Self::Ule => lhs <= rhs,
            Self::Ugt => lhs > rhs,
            Self::Uge => lhs >= rhs,
            Self::Lt => (lhs as i64) < (rhs as i64),
            Self::Le => (lhs as i64) <= (rhs as i64),
            Self::Gt => (lhs as i64) > (rhs as i64),
            Self::Ge => (lhs as i64) >= (rhs as i64),
        }
    }
}

/// Storage domain for a micro-location, mirroring Snowman's
/// `(Domain, BitAddr, BitSize)` triples (`docs/RETDEC_SNOWMAN.md` §3/§8 #0b)
/// and `mopt_t` (`hexrays.hpp:2478`: `mop_r`, `mop_S`, `mop_v`, `mop_z`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LocDomain {
    Reg,
    /// `mop_S` stack variable (before lvar maturity).
    Stack,
    /// `mop_l` local variable (after lvar maturity).
    Local,
    Global,
    Mem,
}

impl LocDomain {
    pub fn is_memory(self) -> bool {
        matches!(self, Self::Stack | Self::Local | Self::Global | Self::Mem)
    }
}

/// A bit-slice of a register, stack slot, global or arbitrary memory.
/// Sub-registers of the same physical register share `id` and overlap in
/// `[bit_offset, bit_offset + bits)`, so `rax`/`eax`/`al` alias correctly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Loc {
    pub domain: LocDomain,
    pub id: u64,
    pub bit_offset: u32,
    pub bits: u16,
}

impl Loc {
    pub fn overlaps(self, other: Self) -> bool {
        if self.domain != other.domain || self.id != other.id || self.bits == 0 || other.bits == 0 {
            return false;
        }
        let a0 = self.bit_offset as u64;
        let b0 = other.bit_offset as u64;
        a0 < b0 + other.bits as u64 && b0 < a0 + self.bits as u64
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MopKind {
    Loc(Loc),
    Const {
        bits: u16,
        value: u64,
    },
    /// `mop_str`: immediate string constant (user representation).
    Str(String),
    Temp(u32, u16),
    /// `mop_a`: address of another operand (`mop_l`, `mop_v`, `mop_S`,
    /// `mop_r` in the SDK; any sized operand here).
    Addr(Box<Mop>),
    /// `mop_c`: jump-table cases as `(case_value, target_ea)` pairs
    /// (`m_jtbl`'s `r` operand, `hexrays.hpp:680`).
    Cases(Vec<(u64, u64)>),
    /// Placeholder for a structured expression not yet lowered (e.g.
    /// `Select` or an unparsable `Raw` assignment); still explicitly sized.
    Expr(String),
}

/// One microinstruction operand. `size` (bytes) and `signed` are present on
/// *every* operand (Snowman sized-Term invariant): `size == 0` means the SDK's
/// `NOSIZE` / `mop_z` empty slot, which lowering never emits.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mop {
    pub size: u8,
    pub signed: bool,
    pub kind: MopKind,
}

impl Mop {
    pub fn loc(loc: Loc, signed: bool) -> Self {
        Self {
            size: ((loc.bits + 7) / 8) as u8,
            signed,
            kind: MopKind::Loc(loc),
        }
    }

    pub fn const_val(value: u64, bits: u16, signed: bool) -> Self {
        let bits = bits.max(8);
        let mask = width_mask(bits);
        Self {
            size: ((bits + 7) / 8) as u8,
            signed,
            kind: MopKind::Const {
                bits,
                value: value & mask,
            },
        }
    }

    pub fn temp(id: u32, bits: u16, signed: bool) -> Self {
        let bits = bits.max(8);
        Self {
            size: ((bits + 7) / 8) as u8,
            signed,
            kind: MopKind::Temp(id, bits),
        }
    }

    /// `mop_str` with explicit NUL-terminated byte size.
    pub fn string(text: impl Into<String>) -> Self {
        let text = text.into();
        let size = (text.len() + 1).min(u8::MAX as usize) as u8;
        Self {
            size: size.max(1),
            signed: false,
            kind: MopKind::Str(text),
        }
    }

    /// `mop_S`: stack variable location with explicit width.
    pub fn stack(id: u64, bits: u16, signed: bool) -> Self {
        let bits = bits.max(8);
        Self::loc(
            Loc {
                domain: LocDomain::Stack,
                id,
                bit_offset: 0,
                bits,
            },
            signed,
        )
    }

    /// `mop_l`: local variable location with explicit width.
    pub fn local(id: u64, bits: u16, signed: bool) -> Self {
        let bits = bits.max(8);
        Self::loc(
            Loc {
                domain: LocDomain::Local,
                id,
                bit_offset: 0,
                bits,
            },
            signed,
        )
    }

    /// `mop_a`: address of `target` (pointer-sized).
    pub fn addr(target: Mop) -> Self {
        Self {
            size: 8,
            signed: false,
            kind: MopKind::Addr(Box::new(target)),
        }
    }

    /// `mop_c`: case table for `m_jtbl`.
    pub fn cases(cases: Vec<(u64, u64)>) -> Self {
        Self {
            size: 8,
            signed: false,
            kind: MopKind::Cases(cases),
        }
    }

    pub fn expr(text: impl Into<String>, size: u8, signed: bool) -> Self {
        Self {
            size: size.max(1),
            signed,
            kind: MopKind::Expr(text.into()),
        }
    }

    pub fn bits(&self) -> u16 {
        match &self.kind {
            MopKind::Loc(l) => l.bits,
            MopKind::Const { bits, .. } => *bits,
            MopKind::Temp(_, bits) => *bits,
            MopKind::Str(_) | MopKind::Addr(_) | MopKind::Cases(_) | MopKind::Expr(_) => {
                self.size as u16 * 8
            }
        }
    }

    pub fn const_value(&self) -> Option<u64> {
        match &self.kind {
            MopKind::Const { value, .. } => Some(*value),
            _ => None,
        }
    }

    pub fn is_const(&self) -> bool {
        matches!(self.kind, MopKind::Const { .. })
    }

    pub fn is_writable(&self) -> bool {
        matches!(
            self.kind,
            MopKind::Loc(_) | MopKind::Temp(_, _) | MopKind::Expr(_)
        )
    }

    /// Key used by the dataflow analyses. `None` for constants and `Expr`
    /// placeholders (which cannot be tracked as storage locations).
    pub fn key(&self) -> Option<MLoc> {
        match self.kind {
            MopKind::Loc(l) => Some(MLoc::Loc(l)),
            MopKind::Temp(id, bits) => Some(MLoc::Temp(id, bits)),
            _ => None,
        }
    }

    /// True when all sized operands satisfy the explicit-size invariant.
    pub fn sized(&self) -> bool {
        self.size > 0 && self.bits() > 0 && self.bits() as usize == self.size as usize * 8
    }

    /// Readable rendering for `Expr` placeholders.
    pub fn display(&self) -> String {
        match &self.kind {
            MopKind::Const { value, .. } => format!("{value:x}"),
            MopKind::Temp(id, _) => format!("t{id}"),
            MopKind::Str(s) => format!("{s:?}"),
            MopKind::Loc(l) => format!("{:?}#{}.{}", l.domain, l.id, l.bit_offset),
            MopKind::Addr(inner) => format!("&{}", inner.display()),
            MopKind::Cases(cases) => {
                let items: Vec<String> =
                    cases.iter().map(|(v, t)| format!("{v:x}=>{t:x}")).collect();
                format!("cases{{{}}}", items.join(","))
            }
            MopKind::Expr(s) => s.clone(),
        }
    }
}

fn width_mask(bits: u16) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn sign_extend(value: u64, bits: u16) -> i64 {
    if bits == 0 || bits >= 64 {
        value as i64
    } else {
        let shift = 64 - bits;
        ((value << shift) as i64) >> shift
    }
}

/// Dataflow location identity (`Loc` bit-slice or virtual `Temp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MLoc {
    Loc(Loc),
    Temp(u32, u16),
}

impl MLoc {
    /// Conservative may-alias for reaching definitions and liveness kills:
    /// overlapping bit-slices of the same unit, any two memory-domain
    /// locations that overlap, plus the full-clobber sentinels.
    pub fn may_alias(self, other: Self) -> bool {
        match (self, other) {
            (Self::Temp(CLOBBER_MEM_ID, 0), _) | (_, Self::Temp(CLOBBER_MEM_ID, 0)) => true,
            (Self::Temp(CLOBBER_REGS_ID, 0), _) | (_, Self::Temp(CLOBBER_REGS_ID, 0)) => true,
            (Self::Temp(a, _), Self::Temp(b, _)) => a == b,
            (Self::Loc(a), Self::Loc(b)) => {
                if a.domain != b.domain || a.id != b.id {
                    return false;
                }
                a.overlaps(b)
            }
            _ => false,
        }
    }

    pub fn is_memory(self) -> bool {
        matches!(self, Self::Loc(l) if l.domain.is_memory())
    }

    pub fn is_reg_or_temp(self) -> bool {
        match self {
            Self::Temp(id, _) => id < CLOBBER_REGS_ID,
            Self::Loc(l) => l.domain == LocDomain::Reg,
        }
    }

    /// Full-clobber sentinels for conservative store/call kills.
    pub fn clobber_all_regs() -> Self {
        Self::Temp(CLOBBER_REGS_ID, 0)
    }
    pub fn clobber_all_mem() -> Self {
        Self::Temp(CLOBBER_MEM_ID, 0)
    }
}

/// One microinstruction: opcode, explicit operand vector, and source EA.
/// Operand roles follow `hexrays.hpp:3791 minsn_t` (`l`, `r`, `d`) in a
/// flattened, unambiguous order documented on [`Minst::def_index`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Minst {
    pub op: Mcode,
    pub operands: Vec<Mop>,
    pub ea: u64,
}

impl Minst {
    /// Index of the written destination operand, if any.
    /// `Mov`/unops: `[src, dst]` → 1; binary ops/`Ldx`/`Seto`/`Setp`:
    /// `[lhs, rhs, dst]` → 2; `Cmp`: `[lhs, rhs, dst, pred]` → 2;
    /// `Call`/`Icall`: `[target, args..., ret?]` → last when writable;
    /// `Phi`: `[args..., dst]` → last; `Pop`/`Und`: `[dst]` → 0;
    /// `Ext`: `[in1, in2, out]` → 2; `Stx`/`Jcnd`/`Jtbl`/`Ijmp`/`Goto`/
    /// `Ret`/`Push` → none.
    pub fn def_index(&self) -> Option<usize> {
        match self.op {
            Mcode::Mov
            | Mcode::Neg
            | Mcode::Not
            | Mcode::Lnot
            | Mcode::Xds
            | Mcode::Xdu
            | Mcode::Low
            | Mcode::High
            | Mcode::Sets
            | Mcode::Fneg
            | Mcode::F2i
            | Mcode::F2u
            | Mcode::I2f
            | Mcode::U2f
            | Mcode::F2f => Some(1),
            Mcode::Add
            | Mcode::Sub
            | Mcode::Mul
            | Mcode::Udiv
            | Mcode::Sdiv
            | Mcode::Umod
            | Mcode::Smod
            | Mcode::And
            | Mcode::Or
            | Mcode::Xor
            | Mcode::Shl
            | Mcode::Shr
            | Mcode::Sar
            | Mcode::Cfadd
            | Mcode::Ofadd
            | Mcode::Cfshl
            | Mcode::Cfshr
            | Mcode::Seto
            | Mcode::Setp
            | Mcode::Fadd
            | Mcode::Fsub
            | Mcode::Fmul
            | Mcode::Fdiv
            | Mcode::Ldx
            | Mcode::Cmp => Some(2),
            Mcode::Pop | Mcode::Und => (!self.operands.is_empty()).then_some(0),
            Mcode::Ext => self
                .operands
                .get(2)
                .filter(|op| op.is_writable())
                .map(|_| 2),
            Mcode::Call | Mcode::Icall | Mcode::Phi => self
                .operands
                .len()
                .checked_sub(1)
                .filter(|&i| self.operands[i].is_writable() && i > 0),
            _ => None,
        }
    }

    /// Indices of operands read by the instruction. For `Call`/`Icall`, all
    /// operands except a trailing writable destination are read (target and
    /// args).
    pub fn read_indices(&self) -> Vec<usize> {
        let n = self.operands.len();
        match self.op {
            Mcode::Nop => Vec::new(),
            Mcode::Goto
            | Mcode::Ret
            | Mcode::Stx
            | Mcode::Jcnd
            | Mcode::Jtbl
            | Mcode::Ijmp
            | Mcode::Push => (0..n).collect(),
            Mcode::Call | Mcode::Icall | Mcode::Phi => match self.def_index() {
                Some(d) => (0..d).collect(),
                None => (0..n).collect(),
            },
            _ => (0..n).filter(|&i| Some(i) != self.def_index()).collect(),
        }
    }

    /// Storage locations defined by this instruction (including conservative
    /// clobber sentinels for `Call`/`Icall`/`Ext` and any memory-writing
    /// instruction).
    pub fn defs(&self) -> Vec<MLoc> {
        let mut out = Vec::new();
        if let Some(k) = self.def_index().and_then(|i| self.operands[i].key()) {
            out.push(k);
        }
        match self.op {
            Mcode::Call | Mcode::Icall | Mcode::Ext => {
                out.push(MLoc::clobber_all_regs());
                out.push(MLoc::clobber_all_mem());
            }
            Mcode::Stx | Mcode::Push | Mcode::Pop => out.push(MLoc::clobber_all_mem()),
            _ => {}
        }
        out
    }

    /// Storage locations read by this instruction.
    pub fn uses(&self) -> Vec<MLoc> {
        self.read_indices()
            .into_iter()
            .filter_map(|i| self.operands[i].key())
            .collect()
    }
}

/// One microcode basic block (`hexrays.hpp:4420 mblock_t`: insns, predset,
/// succset, start ea).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mblock {
    pub id: usize,
    pub ea: u64,
    pub insns: Vec<Minst>,
    pub succs: Vec<usize>,
    pub preds: Vec<usize>,
}

/// Microcode for one function (`hexrays.hpp:5278 mba_t`, `natural` blocks).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mba {
    pub blocks: Vec<Mblock>,
    pub entry: usize,
    /// Cumulative count of microinstructions removed by [`optimize`].
    pub removed_insns: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MbaStats {
    pub blocks: usize,
    pub insns: usize,
    pub removed_insns: usize,
}

pub fn mba_stats(mba: &Mba) -> MbaStats {
    MbaStats {
        blocks: mba.blocks.len(),
        insns: mba.blocks.iter().map(|b| b.insns.len()).sum(),
        removed_insns: mba.removed_insns,
    }
}

// ---- Lowering -------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct SizeHint {
    size: u8,
    signed: bool,
    fp: bool,
}

impl SizeHint {
    const NONE: Self = Self {
        size: 0,
        signed: false,
        fp: false,
    };

    fn from_type(ty: IrType) -> Self {
        Self {
            size: ty.bytes(),
            signed: matches!(ty, IrType::I8 | IrType::I16 | IrType::I32 | IrType::I64),
            fp: matches!(ty, IrType::F32 | IrType::F64),
        }
    }

    fn or(self, fallback: Self) -> Self {
        if self.size > 0 { self } else { fallback }
    }

    fn bits(self) -> u16 {
        (self.size.max(1) as u16) * 8
    }
}

/// Canonical register identity from the register name (Snowman location
/// identity: same physical register across sub-register spellings).
/// Returns `(id, bit_offset, bits)`; `None` for non-register names.
pub fn reg_identity(name: &str) -> Option<(u64, u32, u16)> {
    let n = name.trim().to_ascii_lowercase();
    let families: &[(&[&str], u64)] = &[
        (&["rax", "eax", "ax", "al", "ah"], 0),
        (&["rbx", "ebx", "bx", "bl", "bh"], 1),
        (&["rcx", "ecx", "cx", "cl", "ch"], 2),
        (&["rdx", "edx", "dx", "dl", "dh"], 3),
        (&["rsi", "esi", "si", "sil"], 4),
        (&["rdi", "edi", "di", "dil"], 5),
        (&["rbp", "ebp", "bp", "bpl"], 6),
        (&["rsp", "esp", "sp", "spl"], 7),
        (&["rip", "eip"], 16),
        (&["xzr", "wzr"], 32),
    ];
    for (names, id) in families {
        if names.contains(&n.as_str()) {
            let bits = match n.as_str() {
                "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl"
                | "spl" => 8,
                "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => 16,
                "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eip" | "wzr" => 32,
                _ => 64,
            };
            let off = if n.ends_with('h') && n.len() == 2 {
                8
            } else {
                0
            };
            return Some((*id, off, bits));
        }
    }
    if let Some(rest) = n.strip_prefix('r') {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let suffix = &rest[digits.len()..];
        if (8..=15).contains(&digits.parse::<u64>().unwrap_or(999))
            && matches!(suffix, "" | "b" | "w" | "d" | "l")
        {
            let id = digits.parse::<u64>().unwrap();
            let bits = match suffix {
                "b" | "l" => 8,
                "w" => 16,
                "d" => 32,
                _ => 64,
            };
            return Some((id, 0, bits));
        }
    }
    if let Some(rest) = n.strip_prefix("xmm") {
        if let Ok(id) = rest.parse::<u64>() {
            return Some((64 + id, 0, 128));
        }
    }
    for prefix in ['x', 'w'] {
        if let Some(rest) = n.strip_prefix(prefix) {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(id) = rest.parse::<u64>() {
                    if id <= 30 {
                        return Some((100 + id, 0, if prefix == 'x' { 64 } else { 32 }));
                    }
                }
            }
        }
    }
    None
}

/// Stable, deterministic 64-bit FNV-1a identity for synthetic register or
/// symbol names without physical register numbers.
fn name_identity(name: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in name.trim().to_ascii_lowercase().bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Storage location for a named register, with overlap identity.
pub fn reg_location(name: &str, size_hint: u8) -> Loc {
    match reg_identity(name) {
        Some((id, bit_offset, bits)) => Loc {
            domain: LocDomain::Reg,
            id,
            bit_offset,
            bits: if size_hint > 0 && size_hint as u16 * 8 <= bits {
                size_hint as u16 * 8
            } else {
                bits
            },
        },
        None => Loc {
            domain: LocDomain::Reg,
            id: name_identity(name),
            bit_offset: 0,
            bits: (size_hint.max(1) as u16) * 8,
        },
    }
}

fn is_float_type(ty: IrType) -> bool {
    matches!(ty, IrType::F32 | IrType::F64)
}

fn type_is_signed(ty: IrType) -> bool {
    matches!(ty, IrType::I8 | IrType::I16 | IrType::I32 | IrType::I64)
}

fn value_type(v: &IrValue) -> Option<IrType> {
    match v {
        IrValue::Typed { ty, .. } => Some(*ty),
        IrValue::Tree(e) => expr_type(e),
        _ => None,
    }
}

fn expr_type(e: &IrExpr) -> Option<IrType> {
    match e {
        IrExpr::Val(v) => value_type(v),
        IrExpr::BinOp { op, lhs, rhs } => {
            if op.is_comparison() {
                Some(IrType::Bool)
            } else {
                expr_type(lhs).or_else(|| expr_type(rhs))
            }
        }
        IrExpr::UnOp { op, expr } => match op {
            UnOp::Not => Some(IrType::Bool),
            UnOp::AddrOf => Some(IrType::Ptr),
            UnOp::Neg | UnOp::BNot => expr_type(expr),
            UnOp::Deref => None,
        },
        IrExpr::Cast { ty, .. } => Some(*ty),
        IrExpr::Select { then, els, .. } => expr_type(then).or_else(|| expr_type(els)),
        IrExpr::Load { ty, .. } => Some(*ty),
        IrExpr::Call { .. } => None,
    }
}

fn is_direct_call_target(v: &IrValue) -> bool {
    match v {
        IrValue::Imm(_) | IrValue::Sym(_) => true,
        IrValue::Typed { inner, .. } => is_direct_call_target(inner),
        _ => false,
    }
}

struct Lower {
    next_tmp: u32,
    syms: HashMap<String, u64>,
}

impl Lower {
    fn new(syms: &HashMap<String, u64>) -> Self {
        Self {
            next_tmp: FIRST_TEMP,
            syms: syms.clone(),
        }
    }

    fn tmp(&mut self, hint: SizeHint) -> Mop {
        let op = Mop::temp(self.next_tmp, hint.bits(), hint.signed);
        self.next_tmp += 1;
        op
    }

    fn emit(&self, out: &mut Vec<Minst>, op: Mcode, operands: Vec<Mop>, ea: u64) {
        out.push(Minst { op, operands, ea });
    }

    /// Lower a leaf or typed value into a sized operand. `out` receives any
    /// microinstructions needed to materialise the result.
    fn value(&mut self, v: &IrValue, hint: SizeHint, out: &mut Vec<Minst>, ea: u64) -> Mop {
        match v {
            IrValue::Imm(i) => Mop::const_val(
                *i as u64,
                hint.or(SizeHint {
                    size: 8,
                    signed: *i < 0,
                    ..SizeHint::NONE
                })
                .bits(),
                hint.or(SizeHint {
                    size: 8,
                    signed: *i < 0,
                    ..SizeHint::NONE
                })
                .signed,
            ),
            IrValue::Reg(r) => Mop::loc(reg_location(r, hint.size), hint.signed),
            IrValue::Sym(s) => {
                let bits = hint.bits();
                let id = self
                    .syms
                    .get(s)
                    .copied()
                    .unwrap_or_else(|| name_identity(s));
                Mop::loc(
                    Loc {
                        domain: LocDomain::Global,
                        id,
                        bit_offset: 0,
                        bits,
                    },
                    hint.signed,
                )
            }
            IrValue::Mem {
                base,
                offset,
                size: _,
            } => {
                let h = hint.or(SizeHint {
                    size: 8,
                    signed: false,
                    ..SizeHint::NONE
                });
                match base {
                    None => Mop::loc(
                        Loc {
                            domain: LocDomain::Global,
                            id: *offset as u64,
                            bit_offset: 0,
                            bits: h.bits(),
                        },
                        h.signed,
                    ),
                    Some(b) => {
                        let base_op = self.value(
                            b,
                            SizeHint {
                                size: 8,
                                signed: false,
                                ..SizeHint::NONE
                            },
                            out,
                            ea,
                        );
                        let off_op = Mop::const_val(*offset as u64, 64, *offset < 0);
                        let dst = self.tmp(h);
                        self.emit(out, Mcode::Ldx, vec![base_op, off_op, dst.clone()], ea);
                        dst
                    }
                }
            }
            IrValue::Typed { ty, inner } => {
                let h = SizeHint::from_type(*ty).or(hint);
                self.value(inner, h, out, ea)
            }
            IrValue::Tree(e) => self.expr(e, hint, out, ea),
            IrValue::Expr(s) | IrValue::Unknown(s) => self.scalar_or_placeholder(s, hint),
        }
    }

    fn scalar_or_placeholder(&mut self, s: &str, hint: SizeHint) -> Mop {
        let t = s.trim().trim_end_matches(';').trim();
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            if let Ok(v) = u64::from_str_radix(hex, 16) {
                let h = hint.or(SizeHint {
                    size: 8,
                    signed: false,
                    ..SizeHint::NONE
                });
                return Mop::const_val(v, h.bits(), h.signed);
            }
        }
        if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
            if let Ok(v) = u64::from_str_radix(hex, 16) {
                let h = hint.or(SizeHint {
                    size: 8,
                    signed: true,
                    ..SizeHint::NONE
                });
                return Mop::const_val(v.wrapping_neg(), h.bits(), h.signed);
            }
        }
        if let Ok(v) = t.parse::<i64>() {
            let h = hint.or(SizeHint {
                size: 8,
                signed: v < 0,
                ..SizeHint::NONE
            });
            return Mop::const_val(v as u64, h.bits(), h.signed);
        }
        if t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
            && !t.is_empty()
        {
            let loc = reg_location(t, hint.size);
            return Mop::loc(loc, hint.signed);
        }
        Mop::expr(t, hint.size.max(1), hint.signed)
    }

    fn expr(&mut self, e: &IrExpr, hint: SizeHint, out: &mut Vec<Minst>, ea: u64) -> Mop {
        match e {
            IrExpr::Val(v) => self.value(v, hint, out, ea),
            IrExpr::BinOp { op, lhs, rhs } => {
                let fp_ty = expr_type(lhs)
                    .filter(|t| is_float_type(*t))
                    .or_else(|| expr_type(rhs).filter(|t| is_float_type(*t)));
                let eff_hint = if hint.fp {
                    hint
                } else if let Some(ty) = fp_ty {
                    SizeHint::from_type(ty)
                } else {
                    hint
                };
                let fp = eff_hint.fp || fp_ty.is_some();
                let lt = self.expr(lhs, eff_hint, out, ea);
                let rt = self.expr(rhs, eff_hint, out, ea);
                if op.is_comparison() {
                    let pred = cmp_pred(op);
                    let flag = self.tmp(SizeHint {
                        size: 1,
                        signed: false,
                        ..SizeHint::NONE
                    });
                    let pred_op = Mop::const_val(pred.code(), 8, false);
                    self.emit(out, Mcode::Cmp, vec![lt, rt, flag.clone(), pred_op], ea);
                    flag
                } else {
                    let size = if fp {
                        eff_hint.size.max(1)
                    } else {
                        lt.size.max(rt.size).max(hint.size).max(1)
                    };
                    let signed = eff_hint.signed
                        || (!fp && matches!(op, BinOp::Div | BinOp::Rem | BinOp::AShr));
                    let dst = self.tmp(SizeHint { size, signed, fp });
                    let code = if fp { fp_bin_mcode(op) } else { bin_mcode(op) };
                    self.emit(out, code, vec![lt, rt, dst.clone()], ea);
                    dst
                }
            }
            IrExpr::UnOp { op, expr } => match op {
                UnOp::Neg | UnOp::Not | UnOp::BNot => {
                    let fp_ty = expr_type(expr).filter(|t| is_float_type(*t));
                    let eff_hint = if hint.fp {
                        hint
                    } else if let Some(ty) = fp_ty {
                        SizeHint::from_type(ty)
                    } else {
                        hint
                    };
                    let fp = eff_hint.fp || fp_ty.is_some();
                    let s = self.expr(expr, eff_hint, out, ea);
                    let size = if fp {
                        eff_hint.size.max(1)
                    } else {
                        s.size.max(hint.size).max(1)
                    };
                    let dst = self.tmp(SizeHint {
                        size,
                        signed: eff_hint.signed,
                        fp,
                    });
                    let code = match op {
                        UnOp::Neg if fp => Mcode::Fneg,
                        UnOp::Neg => Mcode::Neg,
                        UnOp::Not => Mcode::Lnot,
                        UnOp::BNot => Mcode::Not,
                        _ => unreachable!(),
                    };
                    self.emit(out, code, vec![s, dst.clone()], ea);
                    dst
                }
                UnOp::AddrOf => self.expr(expr, hint, out, ea),
                UnOp::Deref => {
                    let addr = self.expr(
                        expr,
                        SizeHint {
                            size: 8,
                            signed: false,
                            ..SizeHint::NONE
                        },
                        out,
                        ea,
                    );
                    let dst = self.tmp(hint.or(SizeHint {
                        size: 8,
                        signed: false,
                        ..SizeHint::NONE
                    }));
                    let off = Mop::const_val(0, 64, false);
                    self.emit(out, Mcode::Ldx, vec![addr, off, dst.clone()], ea);
                    dst
                }
            },
            IrExpr::Cast { ty, expr } => {
                let h = SizeHint::from_type(*ty);
                let src_ty = expr_type(expr);
                let src_hint = src_ty.map(SizeHint::from_type).unwrap_or(SizeHint::NONE);
                let s = self.expr(expr, src_hint, out, ea);
                let src_fp = src_ty.is_some_and(is_float_type) || src_hint.fp;
                let dst_fp = is_float_type(*ty);
                let src_signed = src_ty.map(type_is_signed).unwrap_or(s.signed);
                let code = if h.size == 0 || s.size == 0 {
                    None
                } else {
                    match (src_fp, dst_fp) {
                        (true, true) if s.size != h.size => Some(Mcode::F2f),
                        (true, false) => Some(if h.signed { Mcode::F2i } else { Mcode::F2u }),
                        (false, true) => Some(if src_signed { Mcode::I2f } else { Mcode::U2f }),
                        (false, false) if h.size > s.size => {
                            Some(if src_signed { Mcode::Xds } else { Mcode::Xdu })
                        }
                        (false, false) if h.size < s.size => Some(Mcode::Low),
                        (false, false) if h.signed != s.signed => Some(Mcode::Mov),
                        (true, true) if h.signed != s.signed => Some(Mcode::Mov),
                        _ => None,
                    }
                };
                match code {
                    Some(code) => {
                        let dst = self.tmp(h);
                        self.emit(out, code, vec![s, dst.clone()], ea);
                        dst
                    }
                    None => s,
                }
            }
            IrExpr::Load { addr, ty } => {
                let h = SizeHint::from_type(*ty).or(SizeHint {
                    size: 8,
                    signed: false,
                    ..SizeHint::NONE
                });
                let a = self.expr(
                    addr,
                    SizeHint {
                        size: 8,
                        signed: false,
                        ..SizeHint::NONE
                    },
                    out,
                    ea,
                );
                let off = Mop::const_val(0, 64, false);
                let dst = self.tmp(h);
                self.emit(out, Mcode::Ldx, vec![a, off, dst.clone()], ea);
                dst
            }
            IrExpr::Select { cond, then, els } => {
                let c = self.expr(cond, SizeHint::NONE, out, ea);
                let t = self.expr(then, hint, out, ea);
                let el = self.expr(els, hint, out, ea);
                let size = t.size.max(el.size).max(hint.size).max(1);
                Mop::expr(
                    format!("select({}, {}, {})", c.display(), t.display(), el.display()),
                    size,
                    hint.signed,
                )
            }
            IrExpr::Call { func, args } => {
                let tgt = self.expr(
                    func,
                    SizeHint {
                        size: 8,
                        signed: false,
                        ..SizeHint::NONE
                    },
                    out,
                    ea,
                );
                let mut ops = vec![tgt];
                for a in args {
                    ops.push(self.expr(a, SizeHint::NONE, out, ea));
                }
                let dst = self.tmp(hint.or(SizeHint {
                    size: 8,
                    signed: false,
                    ..SizeHint::NONE
                }));
                ops.push(dst.clone());
                let direct = matches!(func.as_ref(), IrExpr::Val(v) if is_direct_call_target(v));
                let code = if direct { Mcode::Call } else { Mcode::Icall };
                self.emit(out, code, ops, ea);
                dst
            }
        }
    }

    /// L-value for `Assign`/`Store`; `Mem` destinations become `Stx`.
    fn lvalue(&mut self, v: &IrValue, hint: SizeHint, out: &mut Vec<Minst>, ea: u64) -> Mop {
        match v {
            IrValue::Mem {
                base,
                offset,
                size: _,
            } => match base {
                None => Mop::loc(
                    Loc {
                        domain: LocDomain::Global,
                        id: *offset as u64,
                        bit_offset: 0,
                        bits: 64,
                    },
                    false,
                ),
                Some(b) => self.value(
                    b,
                    SizeHint {
                        size: 8,
                        signed: false,
                        ..SizeHint::NONE
                    },
                    out,
                    ea,
                ),
            },
            IrValue::Typed { ty, inner } => self.lvalue(inner, SizeHint::from_type(*ty), out, ea),
            _ => self.value(v, hint, out, ea),
        }
    }

    fn assign(&mut self, dst: &IrValue, src: &IrValue, out: &mut Vec<Minst>, ea: u64) {
        let dst_hint = self.dst_size_hint(dst);
        if let IrValue::Mem { base, offset, size } = dst {
            let sz = if *size > 0 {
                *size
            } else {
                dst_hint.size.max(1)
            };
            let h = SizeHint {
                size: sz,
                signed: dst_hint.signed,
                ..SizeHint::NONE
            };
            let val = self.value(src, h, out, ea);
            let off_op = Mop::const_val(*offset as u64, 64, *offset < 0);
            let addr = match base {
                None => Mop::loc(
                    Loc {
                        domain: LocDomain::Global,
                        id: *offset as u64,
                        bit_offset: 0,
                        bits: 64,
                    },
                    false,
                ),
                Some(b) => self.value(
                    b,
                    SizeHint {
                        size: 8,
                        signed: false,
                        ..SizeHint::NONE
                    },
                    out,
                    ea,
                ),
            };
            self.emit(out, Mcode::Stx, vec![val, addr, off_op], ea);
            return;
        }
        let d = self.lvalue(dst, dst_hint, out, ea);
        let src_hint = SizeHint {
            size: d.size,
            signed: d.signed,
            ..SizeHint::NONE
        };
        let s = self.value(src, src_hint, out, ea);
        let s = if s.size > 0 && s.size != d.size && d.size > 0 && s.const_value().is_some() {
            Mop::const_val(s.const_value().unwrap(), d.bits(), d.signed)
        } else {
            s
        };
        self.emit(out, Mcode::Mov, vec![s, d], ea);
    }

    fn dst_size_hint(&self, dst: &IrValue) -> SizeHint {
        match dst {
            IrValue::Typed { ty, .. } => SizeHint::from_type(*ty),
            IrValue::Mem { size, .. } => SizeHint {
                size: *size,
                signed: false,
                ..SizeHint::NONE
            },
            IrValue::Reg(r) => {
                let loc = reg_location(r, 0);
                SizeHint {
                    size: (loc.bits / 8) as u8,
                    signed: false,
                    ..SizeHint::NONE
                }
            }
            _ => SizeHint::NONE,
        }
    }

    fn raw(&mut self, text: &str, out: &mut Vec<Minst>, ea: u64) {
        let t = text.trim().trim_end_matches(';').trim();
        if let Some((dst, rhs)) = t.split_once('=') {
            if rhs.starts_with('=') || dst.contains("==") {
                self.emit(out, Mcode::Nop, vec![], ea);
                return;
            }
            let d = self.scalar_or_placeholder(dst, SizeHint::NONE);
            let s = rhs.trim();
            for (sym, code) in [
                ("<<", Mcode::Shl),
                (">>", Mcode::Shr),
                ("+", Mcode::Add),
                ("-", Mcode::Sub),
                ("*", Mcode::Mul),
                ("/", Mcode::Sdiv),
                ("%", Mcode::Smod),
                ("&", Mcode::And),
                ("|", Mcode::Or),
                ("^", Mcode::Xor),
            ] {
                if let Some((a, b)) = s.split_once(sym) {
                    let h = SizeHint {
                        size: d.size,
                        signed: d.signed,
                        ..SizeHint::NONE
                    };
                    let lt = self.scalar_or_placeholder(a, h);
                    let rt = self.scalar_or_placeholder(b, h);
                    self.emit(out, code, vec![lt, rt, d], ea);
                    return;
                }
            }
            let code = match s.chars().next() {
                Some('-') => Some(Mcode::Neg),
                Some('!') => Some(Mcode::Lnot),
                Some('~') => Some(Mcode::Not),
                _ => None,
            };
            if let Some(code) = code {
                let rest = s[1..].trim();
                let h = SizeHint {
                    size: d.size,
                    signed: d.signed,
                    ..SizeHint::NONE
                };
                let src = self.scalar_or_placeholder(rest, h);
                self.emit(out, code, vec![src, d], ea);
                return;
            }
            let h = SizeHint {
                size: d.size,
                signed: d.signed,
                ..SizeHint::NONE
            };
            let src = self.scalar_or_placeholder(s, h);
            if src != d {
                self.emit(out, Mcode::Mov, vec![src, d], ea);
            }
            return;
        }
        self.emit(out, Mcode::Nop, vec![], ea);
    }

    fn branch_cond(&mut self, cond: &str, out: &mut Vec<Minst>, ea: u64) -> Option<Mop> {
        let comps: &[(&str, CmpPred)] = &[
            ("==", CmpPred::Eq),
            ("!=", CmpPred::Ne),
            ("<=u", CmpPred::Ule),
            (">=u", CmpPred::Uge),
            ("<u", CmpPred::Ult),
            (">u", CmpPred::Ugt),
            ("<=", CmpPred::Le),
            (">=", CmpPred::Ge),
            ("<", CmpPred::Lt),
            (">", CmpPred::Gt),
        ];
        for (sym, pred) in comps {
            if let Some(idx) = cond.find(sym) {
                let lh = SizeHint {
                    size: 8,
                    signed: pred.code() < 6,
                    ..SizeHint::NONE
                };
                let lt = self.scalar_or_placeholder(&cond[..idx], lh);
                let rt = self.scalar_or_placeholder(&cond[idx + sym.len()..], lh);
                let flag = self.tmp(SizeHint {
                    size: 1,
                    signed: false,
                    ..SizeHint::NONE
                });
                let pred_op = Mop::const_val(pred.code(), 8, false);
                self.emit(out, Mcode::Cmp, vec![lt, rt, flag.clone(), pred_op], ea);
                return Some(flag);
            }
        }
        let v = self.scalar_or_placeholder(
            cond,
            SizeHint {
                size: 8,
                signed: false,
                ..SizeHint::NONE
            },
        );
        let zero = Mop::const_val(0, v.bits(), v.signed);
        let flag = self.tmp(SizeHint {
            size: 1,
            signed: false,
            ..SizeHint::NONE
        });
        let pred_op = Mop::const_val(CmpPred::Ne.code(), 8, false);
        self.emit(out, Mcode::Cmp, vec![v, zero, flag.clone(), pred_op], ea);
        Some(flag)
    }

    fn stmt(
        &mut self,
        s: &IrStmt,
        out: &mut Vec<Minst>,
        ea: u64,
        target_ea: &dyn Fn(&str) -> Option<u64>,
        func_ea: u64,
    ) {
        match s {
            IrStmt::Label(_) | IrStmt::Nop => {}
            IrStmt::Raw(t) => self.raw(t, out, ea),
            IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                self.assign(dst, src, out, ea)
            }
            IrStmt::Phi { dst, args } => {
                let d = self.lvalue(dst, self.dst_size_hint(dst), out, ea);
                let h = SizeHint {
                    size: d.size,
                    signed: d.signed,
                    ..SizeHint::NONE
                };
                let mut ops: Vec<Mop> = args.iter().map(|a| self.value(a, h, out, ea)).collect();
                ops.push(d);
                self.emit(out, Mcode::Phi, ops, ea);
            }
            IrStmt::Call { target, args, ret } => {
                let tgt = self.value(
                    target,
                    SizeHint {
                        size: 8,
                        signed: false,
                        ..SizeHint::NONE
                    },
                    out,
                    ea,
                );
                let mut ops = vec![tgt];
                for a in args {
                    ops.push(self.value(a, SizeHint::NONE, out, ea));
                }
                if let Some(r) = ret {
                    let d = self.lvalue(r, self.dst_size_hint(r), out, ea);
                    ops.push(d);
                }
                let code = if is_direct_call_target(target) {
                    Mcode::Call
                } else {
                    Mcode::Icall
                };
                self.emit(out, code, ops, ea);
            }
            IrStmt::Branch { cond, target } => {
                let te = target_ea(target).unwrap_or(func_ea);
                let t = Mop::const_val(te, 64, false);
                match cond {
                    None => self.emit(out, Mcode::Goto, vec![t], ea),
                    Some(c) => {
                        if let Some(flag) = self.branch_cond(c, out, ea) {
                            self.emit(out, Mcode::Jcnd, vec![flag, t], ea);
                        }
                    }
                }
            }
            IrStmt::Switch {
                scrutinee,
                cases,
                default,
            } => {
                let scrut = self.scalar_or_placeholder(
                    scrutinee,
                    SizeHint {
                        size: 8,
                        signed: false,
                        ..SizeHint::NONE
                    },
                );
                for (value, target) in cases {
                    let te = target_ea(target).unwrap_or(func_ea);
                    let flag = self.tmp(SizeHint {
                        size: 1,
                        signed: false,
                        ..SizeHint::NONE
                    });
                    let cmp_val = Mop::const_val(*value as u64, scrut.bits(), *value < 0);
                    let pred_op = Mop::const_val(CmpPred::Eq.code(), 8, false);
                    self.emit(
                        out,
                        Mcode::Cmp,
                        vec![scrut.clone(), cmp_val, flag.clone(), pred_op],
                        ea,
                    );
                    self.emit(
                        out,
                        Mcode::Jcnd,
                        vec![flag, Mop::const_val(te, 64, false)],
                        ea,
                    );
                }
                if let Some(target) = default {
                    let te = target_ea(target).unwrap_or(func_ea);
                    self.emit(out, Mcode::Goto, vec![Mop::const_val(te, 64, false)], ea);
                }
            }
            IrStmt::Return(v) => match v {
                Some(r) => {
                    let op = self.value(r, SizeHint::NONE, out, ea);
                    self.emit(out, Mcode::Ret, vec![op], ea);
                }
                None => self.emit(out, Mcode::Ret, vec![], ea),
            },
        }
    }
}

fn cmp_pred(op: &BinOp) -> CmpPred {
    match op {
        BinOp::Eq => CmpPred::Eq,
        BinOp::Ne => CmpPred::Ne,
        BinOp::Lt => CmpPred::Lt,
        BinOp::Le => CmpPred::Le,
        BinOp::Gt => CmpPred::Gt,
        BinOp::Ge => CmpPred::Ge,
        BinOp::Ult => CmpPred::Ult,
        BinOp::Ule => CmpPred::Ule,
        BinOp::Ugt => CmpPred::Ugt,
        BinOp::Uge => CmpPred::Uge,
        _ => CmpPred::Eq,
    }
}

fn bin_mcode(op: &BinOp) -> Mcode {
    match op {
        BinOp::Add => Mcode::Add,
        BinOp::Sub => Mcode::Sub,
        BinOp::Mul => Mcode::Mul,
        BinOp::Div => Mcode::Sdiv,
        BinOp::Rem => Mcode::Smod,
        BinOp::And => Mcode::And,
        BinOp::Or => Mcode::Or,
        BinOp::Xor => Mcode::Xor,
        BinOp::Shl => Mcode::Shl,
        BinOp::Shr => Mcode::Shr,
        BinOp::AShr => Mcode::Sar,
        _ => Mcode::Nop,
    }
}

fn fp_bin_mcode(op: &BinOp) -> Mcode {
    match op {
        BinOp::Add => Mcode::Fadd,
        BinOp::Sub => Mcode::Fsub,
        BinOp::Mul => Mcode::Fmul,
        BinOp::Div => Mcode::Fdiv,
        _ => bin_mcode(op),
    }
}

/// Build the Hex-Rays table-jump form (`m_jtbl l, r=mcases`) for a
/// validated switch: operands are `[scrutinee, cases, default_target?]`.
/// `lift_ir` keeps the compare-chain lowering (preserving existing CFG edge
/// and shim behaviour); this helper and [`wire_encode`] expose the `m_jtbl`
/// form to callers and plugins.
pub fn make_jtbl(scrutinee: Mop, cases: Vec<(u64, u64)>, default: Option<u64>, ea: u64) -> Minst {
    let mut operands = vec![scrutinee, Mop::cases(cases)];
    if let Some(target) = default {
        operands.push(Mop::const_val(target, 64, false));
    }
    Minst {
        op: Mcode::Jtbl,
        operands,
        ea,
    }
}

/// [`make_jtbl`] over an `IrStmt::Switch`'s signed case values and resolved
/// target EAs (negative values keep their two's-complement low bits).
pub fn jtbl_from_switch(
    scrutinee: Mop,
    cases: &[(i64, u64)],
    default: Option<u64>,
    ea: u64,
) -> Minst {
    make_jtbl(
        scrutinee,
        cases.iter().map(|(v, t)| (*v as u64, *t)).collect(),
        default,
        ea,
    )
}

/// Lower `ir` into a typed `Mba` with explicit sizes and CFG edges.
/// Instruction EAs default to the owning IR block's address (or `ir.addr`);
/// use [`lift_ir_with_eas`] to preserve per-statement source addresses.
pub fn lift_ir(ir: &IrFunction) -> Mba {
    lift_ir_with_eas(ir, &[])
}

/// Lower `ir` with a database-wide symbol map so `IrValue::Sym` resolves to
/// real global/call EAs instead of hashed names.
pub fn lift_ir_with_syms(ir: &IrFunction, syms: &HashMap<String, u64>) -> Mba {
    lift_ir_with_syms_eas(ir, syms, &[])
}

/// Lower `ir` with a parallel vector of per-statement EAs, indexed by the
/// original `(block, statement)` traversal order (matching
/// `crate::ir::normalized_for_cfg`, which is 1:1 on statements).
pub fn lift_ir_with_eas(ir: &IrFunction, stmt_eas: &[u64]) -> Mba {
    lift_ir_with_syms_eas(ir, &HashMap::new(), stmt_eas)
}

/// [`lift_ir_with_eas`] with a symbol map for `IrValue::Sym` EAs.
pub fn lift_ir_with_syms_eas(
    ir: &IrFunction,
    syms: &HashMap<String, u64>,
    stmt_eas: &[u64],
) -> Mba {
    let norm = crate::ir::normalized_for_cfg(ir);
    let cfg = super::cfg::build_cfg(&norm);
    let mut label_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, b) in cfg.blocks.iter().enumerate() {
        if !b.label.is_empty() {
            label_to_idx.entry(b.label.clone()).or_insert(idx);
        }
        for st in &b.stmts {
            if let IrStmt::Label(name) = st {
                label_to_idx.entry(name.clone()).or_insert(idx);
            }
        }
    }
    let mut lower = Lower::new(syms);
    let mut stmt_idx = 0usize;
    let mut blocks = Vec::with_capacity(cfg.blocks.len());
    for (id, b) in cfg.blocks.iter().enumerate() {
        let block_ea = b.addr.unwrap_or(ir.addr);
        let mut insns = Vec::new();
        for st in &b.stmts {
            let ea = stmt_eas
                .get(stmt_idx)
                .copied()
                .filter(|&e| e != 0)
                .unwrap_or(block_ea);
            stmt_idx += 1;
            lower.stmt(
                st,
                &mut insns,
                ea,
                &|name| {
                    label_to_idx
                        .get(name)
                        .and_then(|&i| cfg.blocks[i].addr)
                        .or(Some(block_ea))
                },
                block_ea,
            );
        }
        blocks.push(Mblock {
            id,
            ea: block_ea,
            insns,
            succs: cfg.succs[id].clone(),
            preds: cfg.preds[id].clone(),
        });
    }
    Mba {
        blocks,
        entry: 0,
        removed_insns: 0,
    }
}

// ---- Analyses -------------------------------------------------------------

/// Immediate dominator per block (`super::ssa::compute_dominators`).
pub fn dominators(mba: &Mba) -> Vec<Option<usize>> {
    if mba.blocks.is_empty() {
        return Vec::new();
    }
    let succs: Vec<Vec<usize>> = mba.blocks.iter().map(|b| b.succs.clone()).collect();
    let preds: Vec<Vec<usize>> = mba.blocks.iter().map(|b| b.preds.clone()).collect();
    let reach = super::ssa::reachable_blocks(&succs);
    super::ssa::compute_dominators(&succs, &preds, &reach).1
}

/// True when `a` dominates `b` (every path from entry to `b` passes `a`).
pub fn dominates(idom: &[Option<usize>], a: usize, mut b: usize) -> bool {
    loop {
        if a == b {
            return true;
        }
        match idom.get(b).copied().flatten() {
            Some(d) if d != b => b = d,
            _ => return false,
        }
    }
}

/// Back edges `(latch, header)` of the microcode CFG: every edge
/// `u -> v` where `v` dominates `u`, in source-block order.
pub fn back_edges(mba: &Mba) -> Vec<(usize, usize)> {
    let n = mba.blocks.len();
    if n == 0 {
        return Vec::new();
    }
    let idom = dominators(mba);
    back_edges_with_idom(mba, &idom)
}

fn back_edges_with_idom(mba: &Mba, idom: &[Option<usize>]) -> Vec<(usize, usize)> {
    let n = mba.blocks.len();
    let mut edges = Vec::new();
    for u in 0..n {
        for &v in &mba.blocks[u].succs {
            if v < n && dominates(idom, v, u) {
                edges.push((u, v));
            }
        }
    }
    edges
}

/// Natural loops of the microcode CFG, one per back edge `latch -> header`
/// (header dominates latch); `body` holds the header, the latch and every
/// block that can reach the latch without passing through the header.
pub fn find_loops(mba: &Mba) -> Vec<LoopInfo> {
    let idom = dominators(mba);
    find_loops_with_idom(mba, &idom)
}

fn find_loops_with_idom(mba: &Mba, idom: &[Option<usize>]) -> Vec<LoopInfo> {
    let n = mba.blocks.len();
    let mut loops = Vec::new();
    for (latch, header) in back_edges_with_idom(mba, idom) {
        if latch >= n || header >= n {
            continue;
        }
        let mut in_body = vec![false; n];
        in_body[header] = true;
        let mut stack = Vec::new();
        if latch != header {
            in_body[latch] = true;
            stack.push(latch);
        }
        while let Some(m) = stack.pop() {
            for &p in &mba.blocks[m].preds {
                if p < n && !in_body[p] {
                    in_body[p] = true;
                    stack.push(p);
                }
            }
        }
        let body: Vec<usize> = (0..n).filter(|&node| in_body[node]).collect();
        loops.push(LoopInfo {
            header,
            latch,
            body,
        });
    }
    loops
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Liveness {
    pub live_in: Vec<BTreeSet<MLoc>>,
    pub live_out: Vec<BTreeSet<MLoc>>,
}

/// Backward liveness fixpoint seeded from `Ret` values, `Jcnd` conditions,
/// `Stx` addresses/values, `Call` targets/args and `Ldx` addresses. Calls
/// kill all register locations (clobbered by callee).
pub fn liveness(mba: &Mba) -> Liveness {
    let n = mba.blocks.len();
    let mut live_in = vec![BTreeSet::new(); n];
    let mut live_out = vec![BTreeSet::new(); n];
    for _ in 0..MAX_ITERATIONS {
        let mut changed = false;
        for b in (0..n).rev() {
            let mut out = BTreeSet::new();
            for &s in &mba.blocks[b].succs {
                if s < n {
                    out.extend(live_in[s].iter().copied());
                }
            }
            let mut in_set = out.clone();
            for ins in mba.blocks[b].insns.iter().rev() {
                step_liveness_back(ins, &mut in_set);
            }
            if out != live_out[b] || in_set != live_in[b] {
                live_out[b] = out;
                live_in[b] = in_set;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    Liveness { live_in, live_out }
}

fn step_liveness_back(ins: &Minst, live: &mut BTreeSet<MLoc>) {
    for d in ins.defs() {
        if d == MLoc::clobber_all_regs() {
            live.retain(|k| !k.is_reg_or_temp() || k == &MLoc::clobber_all_mem());
        } else if d == MLoc::clobber_all_mem() {
            live.remove(&d);
        } else {
            live.retain(|k| !d.may_alias(*k));
        }
    }
    for u in ins.uses() {
        live.insert(u);
    }
}

/// Reaching definitions over `MLoc`, indexed as `[block][insn]` = set of
/// `(def_block, def_insn)` sites reaching *before* that instruction.
/// Overlapping sub-registers kill each other; every store or call conservatively
/// kills all memory definitions (and calls kill all registers), so memory is
/// never miscompiled.
pub fn reaching_definitions(mba: &Mba) -> Vec<Vec<BTreeMap<MLoc, BTreeSet<(usize, usize)>>>> {
    let n = mba.blocks.len();
    let mut entry: Vec<BTreeMap<MLoc, BTreeSet<(usize, usize)>>> = vec![BTreeMap::new(); n];
    let mut exit: Vec<BTreeMap<MLoc, BTreeSet<(usize, usize)>>> = vec![BTreeMap::new(); n];
    for _ in 0..MAX_ITERATIONS {
        let mut changed = false;
        for b in 0..n {
            let mut in_state: BTreeMap<MLoc, BTreeSet<(usize, usize)>> = BTreeMap::new();
            for &p in &mba.blocks[b].preds {
                if p < n {
                    for (k, sites) in &exit[p] {
                        in_state
                            .entry(*k)
                            .or_default()
                            .extend(sites.iter().copied());
                    }
                }
            }
            let mut state = in_state.clone();
            for (i, ins) in mba.blocks[b].insns.iter().enumerate() {
                step_reaching(ins, (b, i), &mut state);
            }
            if in_state != entry[b] || state != exit[b] {
                entry[b] = in_state;
                exit[b] = state;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut per_insn = Vec::with_capacity(n);
    for b in 0..n {
        let mut state = entry[b].clone();
        let mut insns = Vec::with_capacity(mba.blocks[b].insns.len());
        for (i, ins) in mba.blocks[b].insns.iter().enumerate() {
            insns.push(state.clone());
            step_reaching(ins, (b, i), &mut state);
        }
        per_insn.push(insns);
    }
    per_insn
}

fn step_reaching(
    ins: &Minst,
    site: (usize, usize),
    state: &mut BTreeMap<MLoc, BTreeSet<(usize, usize)>>,
) {
    for d in ins.defs() {
        if d == MLoc::clobber_all_regs() {
            state.retain(|k, _| !k.is_reg_or_temp());
        } else if d == MLoc::clobber_all_mem() {
            state.retain(|k, _| !k.is_memory());
        } else {
            state.retain(|k, _| !d.may_alias(*k));
        }
        state.entry(d).or_default().insert(site);
    }
}

/// Abstract value derived from a unique reaching definition site.
#[derive(Clone, Debug, PartialEq, Eq)]
enum AbsVal {
    Const { value: u64, bits: u16, signed: bool },
    Copy(MLoc, u16, bool),
    Neg(MLoc, u16, bool),
    Not(MLoc, u16, bool),
}

impl AbsVal {
    fn from_insn(ins: &Minst) -> Option<Self> {
        let dst = ins.def_index().and_then(|i| ins.operands.get(i))?;
        let bits = dst.bits();
        let signed = dst.signed;
        match ins.op {
            Mcode::Mov | Mcode::Phi => {
                if ins.op == Mcode::Phi {
                    // A phi is constant only when every incoming arm agrees.
                    if ins.operands.len() < 2 {
                        return None;
                    }
                    let arms = &ins.operands[..ins.operands.len() - 1];
                    let value = arms.first()?.const_value()?;
                    if !arms.iter().all(|o| o.const_value() == Some(value)) {
                        return None;
                    }
                    return Some(Self::Const {
                        value: value & width_mask(bits),
                        bits,
                        signed,
                    });
                }
                let src = ins.operands.first()?;
                if let Some(v) = src.const_value() {
                    Some(Self::Const {
                        value: v,
                        bits,
                        signed,
                    })
                } else if ins.op == Mcode::Mov {
                    src.key()
                        .filter(|k| k.is_reg_or_temp())
                        .map(|k| Self::Copy(k, src.bits(), src.signed))
                } else {
                    None
                }
            }
            Mcode::Neg
            | Mcode::Not
            | Mcode::Lnot
            | Mcode::Xds
            | Mcode::Xdu
            | Mcode::Low
            | Mcode::High
            | Mcode::Sets => {
                let src = ins.operands.first()?;
                if let Some(v) = src.const_value() {
                    let v = fold_unary(ins.op, v, src.bits(), bits)?;
                    Some(Self::Const {
                        value: v & width_mask(bits),
                        bits,
                        signed,
                    })
                } else if matches!(ins.op, Mcode::Neg | Mcode::Not) {
                    let k = src.key().filter(|k| k.is_reg_or_temp())?;
                    Some(if ins.op == Mcode::Neg {
                        Self::Neg(k, src.bits(), src.signed)
                    } else {
                        Self::Not(k, src.bits(), src.signed)
                    })
                } else {
                    None
                }
            }
            Mcode::Cmp => {
                let l = ins.operands.first()?.const_value()?;
                let r = ins.operands.get(1)?.const_value()?;
                let pred = CmpPred::from_code(ins.operands.get(3)?.const_value()?)?;
                Some(Self::Const {
                    value: pred.eval(l, r) as u64,
                    bits,
                    signed,
                })
            }
            _ if ins.op.is_binary() => {
                let l = ins.operands.first()?.const_value()?;
                let r = ins.operands.get(1)?.const_value()?;
                let l_signed = ins.operands[0].signed;
                fold_binary(ins.op, l, r, bits, ins.operands[0].bits(), l_signed).map(|v| {
                    Self::Const {
                        value: v,
                        bits,
                        signed,
                    }
                })
            }
            _ => None,
        }
    }
}

fn fold_unary(op: Mcode, v: u64, src_bits: u16, dst_bits: u16) -> Option<u64> {
    let src_mask = width_mask(src_bits);
    let a = v & src_mask;
    let result = match op {
        Mcode::Neg => a.wrapping_neg(),
        Mcode::Not => !a,
        Mcode::Lnot => (a == 0) as u64,
        Mcode::Xds => sign_extend(a, src_bits) as u64,
        Mcode::Xdu => a,
        Mcode::Low => a,
        Mcode::High => {
            if dst_bits == 0 || dst_bits >= src_bits {
                0
            } else {
                a >> (src_bits - dst_bits)
            }
        }
        Mcode::Sets => (sign_extend(a, src_bits) < 0) as u64,
        _ => return None,
    };
    Some(result & width_mask(dst_bits))
}

fn fold_binary(op: Mcode, l: u64, r: u64, bits: u16, l_bits: u16, _l_signed: bool) -> Option<u64> {
    let mask = width_mask(bits);
    let op_bits = if l_bits > 0 { l_bits } else { bits };
    let op_mask = width_mask(op_bits);
    let (a, b) = (l & op_mask, r & op_mask);
    let result = match op {
        Mcode::Add => a.wrapping_add(b),
        Mcode::Sub => a.wrapping_sub(b),
        Mcode::Mul => a.wrapping_mul(b),
        Mcode::Udiv => a.checked_div(b)?,
        Mcode::Sdiv => {
            let sa = sign_extend(a, bits);
            let sb = sign_extend(b, bits);
            sa.checked_div(sb)? as u64
        }
        Mcode::Umod => a.checked_rem(b)?,
        Mcode::Smod => {
            let sa = sign_extend(a, bits);
            let sb = sign_extend(b, bits);
            sa.checked_rem(sb)? as u64
        }
        Mcode::And => a & b,
        Mcode::Or => a | b,
        Mcode::Xor => a ^ b,
        Mcode::Shl => a.wrapping_shl((b & 63) as u32),
        Mcode::Shr => a.wrapping_shr((b & 63) as u32),
        Mcode::Sar => (sign_extend(a, bits) >> (b & 63)) as u64,
        Mcode::Cfadd => {
            if op_bits == 0 || op_bits > 64 {
                0
            } else {
                (((a as u128 + b as u128) >> op_bits) & 1) as u64
            }
        }
        Mcode::Ofadd => {
            if op_bits == 0 || op_bits > 64 {
                0
            } else {
                let sa = sign_extend(a, op_bits) as i128;
                let sb = sign_extend(b, op_bits) as i128;
                let sum = sa + sb;
                let min = -(1i128 << (op_bits - 1));
                let max = (1i128 << (op_bits - 1)) - 1;
                (sum < min || sum > max) as u64
            }
        }
        Mcode::Cfshl => {
            if b == 0 || op_bits == 0 || b >= op_bits as u64 {
                0
            } else {
                (a >> (op_bits as u64 - b)) & 1
            }
        }
        Mcode::Cfshr => {
            if b == 0 || op_bits == 0 || b > op_bits as u64 {
                0
            } else {
                (a >> (b - 1)) & 1
            }
        }
        Mcode::Seto => {
            if op_bits == 0 || op_bits > 64 {
                0
            } else {
                let sa = sign_extend(a, op_bits) as i128;
                let sb = sign_extend(b, op_bits) as i128;
                let diff = sa - sb;
                let min = -(1i128 << (op_bits - 1));
                let max = (1i128 << (op_bits - 1)) - 1;
                (diff < min || diff > max) as u64
            }
        }
        Mcode::Setp => {
            // m_setp is the parity/unordered condition-code result; without
            // floating compare flags in our IR only constant parity of the
            // low byte of l-r is well-defined here.
            let diff = a.wrapping_sub(b) & 0xff;
            ((diff.count_ones() & 1) == 0) as u64
        }
        Mcode::Fadd | Mcode::Fsub | Mcode::Fmul | Mcode::Fdiv => return None,
        _ => return None,
    };
    Some(result & mask)
}

// ---- Optimizer ------------------------------------------------------------

fn live_after(mba: &Mba, live: &Liveness, b: usize, i: usize) -> BTreeSet<MLoc> {
    let mut set = live.live_out.get(b).cloned().unwrap_or_default();
    let insns = &mba.blocks[b].insns;
    for ins in insns[i + 1..].iter().rev() {
        step_liveness_back(ins, &mut set);
    }
    set
}

/// Apply dominance-aware constant/copy propagation and algebraic
/// simplification to one instruction. Returns true when it changed.
fn rewrite_insn(
    ins: &mut Minst,
    rd: &BTreeMap<MLoc, BTreeSet<(usize, usize)>>,
    mba: &Mba,
    idom: &[Option<usize>],
    b: usize,
    i: usize,
    live: &BTreeSet<MLoc>,
) -> bool {
    let mut changed = false;
    // Propagate into read operands in program order; each substitution uses
    // reaching definitions from before this instruction (so earlier
    // substitutions in this insn do not cascade unsoundly).
    let reads = ins.read_indices();
    for idx in reads {
        let Some(key) = ins.operands[idx].key() else {
            continue;
        };
        if !key.is_reg_or_temp() {
            continue;
        }
        let Some(sites) = rd.get(&key) else {
            continue;
        };
        if sites.len() != 1 {
            continue;
        }
        let &(db, di) = sites.iter().next().unwrap();
        if db >= mba.blocks.len() || di >= mba.blocks[db].insns.len() {
            continue;
        }
        if !(db == b && di < i) && !dominates(idom, db, b) {
            continue;
        }
        let val = AbsVal::from_insn(&mba.blocks[db].insns[di]);
        let op = &mut ins.operands[idx];
        match val {
            Some(AbsVal::Const {
                value,
                bits: vb,
                signed,
            }) if op.is_const() == false => {
                let bits = op.bits();
                let c = Mop::const_val(value, bits, op.signed || signed);
                if *op != c && (vb >= bits || value <= width_mask(bits)) {
                    *op = c;
                    changed = true;
                }
            }
            Some(AbsVal::Copy(src, sb, ss)) => {
                if sb == op.bits() && !live.contains(&src) {
                    continue;
                }
                let replacement = Mop {
                    size: (sb / 8) as u8,
                    signed: ss,
                    kind: match src {
                        MLoc::Loc(l) => MopKind::Loc(l),
                        MLoc::Temp(id, bits) => MopKind::Temp(id, bits),
                    },
                };
                if replacement != *op && sb == op.bits() {
                    *op = replacement;
                    changed = true;
                }
            }
            Some(AbsVal::Neg(_src, sb, ss)) | Some(AbsVal::Not(_src, sb, ss)) => {
                // Only used by algebraic simplification below via a second
                // rewrite pass; no direct operand substitution.
                let _ = (sb, ss);
            }
            _ => {}
        }
    }
    changed |= simplify_insn(ins);
    changed
}

/// Peephole algebraic simplification on sized operands.
fn simplify_insn(ins: &mut Minst) -> bool {
    let before = ins.clone();
    let dst = match ins.def_index() {
        Some(i) => ins.operands[i].clone(),
        None => return false,
    };
    let bits = dst.bits();
    match ins.op {
        Mcode::Mov => {
            if let Some(v) = ins.operands[0].const_value() {
                ins.operands[0] = Mop::const_val(v, bits, dst.signed);
            }
            if ins.operands[0] == dst {
                ins.op = Mcode::Nop;
                ins.operands.clear();
            }
        }
        Mcode::Neg
        | Mcode::Not
        | Mcode::Lnot
        | Mcode::Xds
        | Mcode::Xdu
        | Mcode::Low
        | Mcode::High
        | Mcode::Sets => {
            if let Some(v) = ins.operands[0].const_value() {
                if let Some(r) = fold_unary(ins.op, v, ins.operands[0].bits(), bits) {
                    ins.op = Mcode::Mov;
                    ins.operands = vec![Mop::const_val(r, bits, dst.signed), dst];
                }
            }
        }
        Mcode::Cmp => {
            if let (Some(l), Some(r)) =
                (ins.operands[0].const_value(), ins.operands[1].const_value())
            {
                if let Some(pred) =
                    CmpPred::from_code(ins.operands[3].const_value().unwrap_or(u64::MAX))
                {
                    let v = pred.eval(l, r) as u64;
                    ins.op = Mcode::Mov;
                    ins.operands = vec![Mop::const_val(v, bits, false), dst];
                }
            }
        }
        Mcode::Phi => {
            if ins.operands.len() >= 3 {
                let first = &ins.operands[0];
                if ins.operands[..ins.operands.len() - 1]
                    .iter()
                    .all(|o| o == first)
                {
                    ins.op = Mcode::Mov;
                    ins.operands = vec![first.clone(), dst];
                }
            }
        }
        _ if ins.op.is_binary() => {
            let l = ins.operands[0].clone();
            let r = ins.operands[1].clone();
            let (lv, rv) = (l.const_value(), r.const_value());
            if let (Some(a), Some(b)) = (lv, rv) {
                if let Some(v) = fold_binary(ins.op, a, b, bits, l.bits(), l.signed) {
                    ins.op = Mcode::Mov;
                    ins.operands = vec![Mop::const_val(v, bits, dst.signed), dst];
                    return *ins != before;
                }
            }
            let mask = width_mask(bits);
            let zero = |op: &Mop| op.const_value().is_some_and(|v| (v & mask) == 0);
            let one = |op: &Mop| op.const_value().is_some_and(|v| (v & mask) == 1);
            let same = l.key().is_some() && l.key() == r.key() && l.bits() == r.bits();
            let mov = |src: Mop, dst: Mop| Some((Mcode::Mov, vec![src, dst]));
            let replacement: Option<(Mcode, Vec<Mop>)> = match ins.op {
                Mcode::Add | Mcode::Or | Mcode::Xor | Mcode::Shl | Mcode::Shr | Mcode::Sar => {
                    if zero(&r) {
                        mov(l, dst)
                    } else if zero(&l) && matches!(ins.op, Mcode::Add | Mcode::Or | Mcode::Xor) {
                        mov(r, dst)
                    } else if (ins.op == Mcode::Xor || ins.op == Mcode::Sub) && same {
                        Some((Mcode::Mov, vec![Mop::const_val(0, bits, dst.signed), dst]))
                    } else if matches!(ins.op, Mcode::Or | Mcode::And) && same {
                        mov(l, dst)
                    } else if ins.op == Mcode::And && (zero(&l) || zero(&r)) {
                        Some((Mcode::Mov, vec![Mop::const_val(0, bits, dst.signed), dst]))
                    } else {
                        None
                    }
                }
                Mcode::Sub => {
                    if zero(&r) {
                        mov(l, dst)
                    } else if same {
                        Some((Mcode::Mov, vec![Mop::const_val(0, bits, dst.signed), dst]))
                    } else {
                        None
                    }
                }
                Mcode::Mul => {
                    if one(&r) {
                        mov(l, dst)
                    } else if one(&l) {
                        mov(r, dst)
                    } else if zero(&l) || zero(&r) {
                        Some((Mcode::Mov, vec![Mop::const_val(0, bits, dst.signed), dst]))
                    } else {
                        None
                    }
                }
                Mcode::Udiv | Mcode::Sdiv => {
                    if one(&r) {
                        mov(l, dst)
                    } else {
                        None
                    }
                }
                Mcode::Umod | Mcode::Smod => {
                    if one(&r) {
                        Some((Mcode::Mov, vec![Mop::const_val(0, bits, dst.signed), dst]))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some((op, operands)) = replacement {
                ins.op = op;
                ins.operands = operands;
            }
        }
        _ => {}
    }
    *ins != before
}

/// Simplify double negation (`-(-x)`) and double bitwise complement
/// (`~(~x)`) using knowledge of the defining instruction.
fn simplify_double_unary(
    ins: &mut Minst,
    rd: &BTreeMap<MLoc, BTreeSet<(usize, usize)>>,
    mba: &Mba,
    idom: &[Option<usize>],
    b: usize,
    i: usize,
) -> bool {
    if !matches!(ins.op, Mcode::Neg | Mcode::Not) {
        return false;
    }
    let Some(key) = ins.operands[0].key() else {
        return false;
    };
    let Some(sites) = rd.get(&key) else {
        return false;
    };
    if sites.len() != 1 {
        return false;
    }
    let &(db, di) = sites.iter().next().unwrap();
    if db >= mba.blocks.len() || di >= mba.blocks[db].insns.len() {
        return false;
    }
    if !(db == b && di < i) && !dominates(idom, db, b) {
        return false;
    }
    let def = &mba.blocks[db].insns[di];
    if def.op != ins.op {
        return false;
    }
    let Some(inner) = def.operands.first().cloned() else {
        return false;
    };
    let dst = ins.operands[1].clone();
    if inner.bits() != dst.bits() {
        return false;
    }
    ins.op = Mcode::Mov;
    ins.operands = vec![inner, dst];
    true
}

/// Remove blocks unreachable from `entry` and renumber ids/edges.
fn remove_unreachable(mba: &mut Mba) -> bool {
    let n = mba.blocks.len();
    let mut seen = vec![false; n];
    let mut queue = VecDeque::new();
    if mba.entry < n {
        seen[mba.entry] = true;
        queue.push_back(mba.entry);
    }
    while let Some(b) = queue.pop_front() {
        for &s in &mba.blocks[b].succs {
            if s < n && !seen[s] {
                seen[s] = true;
                queue.push_back(s);
            }
        }
    }
    if seen.iter().all(|&v| v) {
        return false;
    }
    let mut remap = vec![usize::MAX; n];
    let mut next = 0usize;
    for (i, &keep) in seen.iter().enumerate() {
        if keep {
            remap[i] = next;
            next += 1;
        }
    }
    let mut blocks = Vec::with_capacity(next);
    for (i, b) in mba.blocks.iter().enumerate() {
        if !seen[i] {
            mba.removed_insns += b.insns.len();
            continue;
        }
        let mut insns = Vec::with_capacity(b.insns.len());
        for ins in &b.insns {
            if ins.op != Mcode::Nop {
                insns.push(ins.clone());
            } else {
                mba.removed_insns += 1;
            }
        }
        blocks.push(Mblock {
            id: remap[i],
            ea: b.ea,
            insns,
            succs: b
                .succs
                .iter()
                .filter_map(|&s| remap.get(s).copied().filter(|&r| r != usize::MAX))
                .collect(),
            preds: b
                .preds
                .iter()
                .filter_map(|&p| remap.get(p).copied().filter(|&r| r != usize::MAX))
                .collect(),
        });
    }
    mba.blocks = blocks;
    mba.entry = remap.get(mba.entry).copied().unwrap_or(0);
    true
}

/// A definition in a loop body whose destination is live at a loop header
/// may carry a value around the back edge, so dead-code elimination keeps it
/// even when the local backward liveness step did not reach the header within
/// the bounded fixpoint.
fn is_loop_carried(ins: &Minst, b: usize, loops: &[LoopInfo], live: &Liveness) -> bool {
    let Some(k) = ins
        .def_index()
        .and_then(|i| ins.operands.get(i))
        .and_then(|op| op.key())
    else {
        return false;
    };
    loops.iter().any(|l| {
        l.body.contains(&b)
            && live
                .live_in
                .get(l.header)
                .is_some_and(|set| set.iter().any(|x| x.may_alias(k)))
    })
}

/// Iteratively optimise the microcode to a fixpoint (at most
/// [`MAX_ITERATIONS`] rounds): dominance-aware constant/copy propagation,
/// algebraic simplification, liveness-based dead microinstruction elimination,
/// and unreachable block removal. Deterministic; preserves EAs and side
/// effects (`Stx`, `Call`, `Ret`, control transfers), and keeps loop-carried
/// definitions identified by [`find_loops`].
pub fn optimize(mba: &mut Mba) {
    for _ in 0..MAX_ITERATIONS {
        let before = mba_stats_no_removed(mba);
        let reach = reaching_definitions(mba);
        let live = liveness(mba);
        let idom = dominators(mba);
        let loops = find_loops_with_idom(mba, &idom);
        let mut changed = false;
        for b in 0..mba.blocks.len() {
            let mut i = 0;
            while i < mba.blocks[b].insns.len() {
                let env = reach[b].get(i).cloned().unwrap_or_default();
                let after = live_after(mba, &live, b, i);
                let mut ins = mba.blocks[b].insns[i].clone();
                let pruned = rewrite_insn(&mut ins, &env, mba, &idom, b, i, &after);
                let double = simplify_double_unary(&mut ins, &env, mba, &idom, b, i);
                if pruned || double {
                    mba.blocks[b].insns[i] = ins;
                    changed = true;
                }
                // Dead pure instruction elimination via liveness.
                if mba.blocks[b].insns[i].op.is_pure() {
                    let dead = match mba.blocks[b].insns[i].def_index() {
                        Some(d) => mba.blocks[b].insns[i].operands[d]
                            .key()
                            .is_none_or(|k| !after.contains(&k)),
                        None => true,
                    };
                    if dead && !is_loop_carried(&mba.blocks[b].insns[i], b, &loops, &live) {
                        mba.blocks[b].insns.remove(i);
                        mba.removed_insns += 1;
                        changed = true;
                        continue;
                    }
                }
                i += 1;
            }
        }
        changed |= remove_unreachable(mba);
        if !changed || mba_stats_no_removed(mba) == before {
            break;
        }
    }
}

fn mba_stats_no_removed(mba: &Mba) -> (usize, usize, Vec<(Mcode, Vec<Mop>, u64)>) {
    let insns = mba
        .blocks
        .iter()
        .flat_map(|b| b.insns.iter().map(|i| (i.op, i.operands.clone(), i.ea)))
        .collect();
    (
        mba.blocks.len(),
        mba.blocks.iter().map(|b| b.insns.len()).sum(),
        insns,
    )
}

/// Convenience entry point: lift a database function to IR, lower to typed
/// microcode, and optimise it.
pub fn decompile_microcode(db: &crate::model::Database, func: &crate::model::Function) -> Mba {
    let ir = super::decompile_ir(db, func);
    let eas = statement_eas(db, func, &ir);
    let mut mba = lift_ir_with_syms_eas(&ir, &db_symbol_map(db), &eas);
    optimize(&mut mba);
    mba
}

/// Database-wide name -> address map for global and call target EAs.
pub fn db_symbol_map(db: &crate::model::Database) -> HashMap<String, u64> {
    let mut syms = HashMap::new();
    for f in &db.functions {
        syms.insert(f.name.clone(), f.addr);
    }
    for imp in &db.imports {
        if let Some(a) = imp.addr {
            syms.insert(imp.name.clone(), a);
        }
    }
    syms
}

/// Reconstruct per-statement source EAs for an IR lifted from `func`.
/// Matches the raw annotated line text from the lifter's `PseudoLine` vector
/// to the IR statement text; anything unmatched falls back to the owning IR
/// block's address (see [`lift_ir_with_eas`]).
pub fn statement_eas(
    db: &crate::model::Database,
    func: &crate::model::Function,
    ir: &IrFunction,
) -> Vec<u64> {
    let mut eas: Vec<u64> = Vec::new();
    let lines: Vec<crate::model::PseudoLine> = if db.format == "demo" {
        func.pseudo.clone()
    } else if matches!(db.isa.as_str(), "jvm" | "cil") && !func.pseudo.is_empty() {
        func.pseudo.clone()
    } else {
        super::pattern::lift_with_database(
            &func.name,
            &func.instructions,
            &db.isa,
            &|addr| db.name_for_addr(addr),
            &|addr| db.typed_string_at(addr).map(|s| s.text),
            db,
        )
    };
    // Index annotated lines by their trimmed text so both the `Raw` and
    // migrated typed `Assign` statements can find their source EA.
    let mut by_text: HashMap<String, VecDeque<u64>> = HashMap::new();
    for l in lines {
        let t = l.text.trim().trim_end_matches(';').trim();
        if t.is_empty() || t == "{" || t == "}" {
            continue;
        }
        if let Some(ea) = l.addr {
            by_text.entry(t.to_string()).or_default().push_back(ea);
        }
    }
    let norm = crate::ir::normalized_for_cfg(ir);
    for block in &norm.blocks {
        let fallback = block.addr.unwrap_or(func.addr);
        for st in &block.stmts {
            let key = stmt_text(st);
            let ea = by_text
                .get_mut(&key)
                .and_then(|q| q.pop_front())
                .unwrap_or(fallback);
            eas.push(ea);
        }
    }
    eas
}

fn stmt_text(st: &IrStmt) -> String {
    match st {
        IrStmt::Raw(t) => t.trim().trim_end_matches(';').trim().to_string(),
        IrStmt::Assign { dst, src } => format!("{} = {}", dst.text(), src.text()),
        IrStmt::Store { dst, src } => format!("{} = {}", dst.text(), src.text()),
        IrStmt::Branch { cond: None, target } => format!("goto {target};"),
        IrStmt::Branch {
            cond: Some(c),
            target,
        } => format!("if ({c}) goto {target};"),
        IrStmt::Return(None) => "return;".to_string(),
        IrStmt::Return(Some(v)) => format!("return {};", v.text()),
        IrStmt::Label(name) => format!("{name}:"),
        other => format!("{other:?}"),
    }
}

/// Iterate over every operand of an `Mba` (used by invariant checks and
/// wire encoding).
pub fn all_operands(mba: &Mba) -> impl Iterator<Item = &Mop> {
    mba.blocks
        .iter()
        .flat_map(|b| b.insns.iter())
        .flat_map(|i| i.operands.iter())
}

/// Verify the explicit-size/signedness invariant over all operands.
pub fn sized_operands(mba: &Mba) -> bool {
    all_operands(mba).all(|op| op.sized())
}

// ---- Wire emission for the Wine Hex-Rays shim ------------------------------

/// `tools/wine-ida-shim/shim.c:2167` `SHIM_MBA_MAX_BLOCKS`.
pub const SHIM_MAX_BLOCKS: usize = 64;
/// `tools/wine-ida-shim/shim.c:2168` `SHIM_MBA_MAX_INSNS`.
pub const SHIM_MAX_INSNS: usize = 512;
/// `tools/wine-ida-shim/shim.c:2170` `SHIM_MBA_MAX_EDGES`.
pub const SHIM_MAX_EDGES: usize = 8;

fn mop_token(op: &Mop) -> Option<String> {
    match &op.kind {
        MopKind::Const { value, .. } => Some(format!("n{:x}", value)),
        MopKind::Temp(id, _) => Some(format!("r{}.{}", id, op.size.max(1))),
        MopKind::Str(text) => {
            let hex: String = text.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
            Some(format!("s{hex}"))
        }
        MopKind::Addr(inner) => mop_token(inner).map(|t| format!("a{t}")),
        MopKind::Cases(cases) => {
            if cases.is_empty() {
                Some("c-".to_string())
            } else {
                let items: Vec<String> =
                    cases.iter().map(|(v, t)| format!("{v:x}:{t:x}")).collect();
                Some(format!("c{}", items.join(",")))
            }
        }
        MopKind::Loc(l) => match l.domain {
            LocDomain::Reg => Some(format!("r{}.{}", l.id, op.size.max(1))),
            // Stack slots are synthetic registers disjoint from physical
            // regs and temps, so the shim's mop_r slot carries their width.
            LocDomain::Stack => Some(format!(
                "r{}.{}",
                800u64.saturating_add(l.id & 0xff),
                op.size.max(1)
            )),
            LocDomain::Local => Some(format!("l{}.{}", l.id, op.size.max(1))),
            LocDomain::Global | LocDomain::Mem => Some(format!("m{:x}.{}", l.id, op.size.max(1))),
        },
        MopKind::Expr(_) => None,
    }
}

/// Branch and call targets are `mop_v` (global/EA) in Hex-Rays
/// (`hexrays.hpp:682`: `m_jcnd` target is `mop_v` or `mop_b`), even though the
/// micro-IR stores the target EA as a `Const`.
fn target_token(op: &Mop) -> Option<String> {
    match &op.kind {
        MopKind::Const { value, .. } => Some(format!("m{:x}.8", value)),
        _ => mop_token(op),
    }
}

fn role_meta(ops: &[Option<&Mop>]) -> String {
    let mut meta = String::from(";S");
    for (i, op) in ops.iter().enumerate() {
        if i > 0 {
            meta.push(',');
        }
        match op {
            Some(m) => {
                meta.push_str(&m.size.to_string());
                meta.push(if m.signed { 's' } else { 'u' });
            }
            None => meta.push('-'),
        }
    }
    meta
}

fn edge_list(edges: &[usize], remap: &[usize]) -> String {
    let mut out: Vec<String> = Vec::new();
    for &e in edges {
        if let Some(&s) = remap.get(e) {
            if s != usize::MAX && !out.iter().any(|x| x == &s.to_string()) {
                out.push(s.to_string());
            }
            if out.len() >= SHIM_MAX_EDGES {
                break;
            }
        }
    }
    if out.is_empty() {
        "-".to_string()
    } else {
        out.join(",")
    }
}

/// Serialize an `Mba` into the shim's `BLOCK`/`INSN` wire grammar
/// (`tools/wine-ida-shim/shim.c:2362 shim_mba_build_from_wire`), honouring its
/// 64-block / 512-insn / 8-edge caps. Each `INSN` carries real source EAs and
/// numeric `hexrays.hpp:625 mcode_t` opcodes; an additive 7th token `;S...`
/// records operand byte sizes and signedness for the oriented wire, ignored
/// by the old shim's six-field `sscanf`.
///
/// Wire gaps: `Mcode::Phi` has no `mcode_t` in the SDK (m_max=0x49) and is
/// skipped; `MopKind::Expr` placeholders cannot be encoded as shim operands
/// and their instruction is skipped. `Call`/`Icall` expand into `m_mov`
/// argument setup into `r300+i` (which the shim tags `OPROP_ABI`) plus one
/// `m_call` (0x38) or `m_icall` (0x39). Additive operand tokens: `mop_str`
/// `s<hex>`, `mop_a` `a<inner>`, `mop_l` `l<id>.<size>`, `mop_S` synthetic
/// `r800+id.<size>`, `mop_c` `c<value>:<target>,...`; old shim parsers map
/// unknown tags to `mop_z` instead of rejecting the line.
pub fn wire_encode(mba: &Mba) -> String {
    let n = mba.blocks.len().min(SHIM_MAX_BLOCKS);
    let mut remap = vec![usize::MAX; mba.blocks.len()];
    for i in 0..n {
        remap[i] = i;
    }
    let mut out = String::new();
    let mut insn_budget = SHIM_MAX_INSNS;
    for serial in 0..n {
        let b = &mba.blocks[serial];
        if n > 1 {
            out.push_str(&format!(
                "BLOCK {} {:x} P{} S{}\n",
                serial,
                b.ea,
                edge_list(&b.preds, &remap),
                edge_list(&b.succs, &remap)
            ));
        } else {
            out.push_str(&format!("BLOCK {} {:x}\n", serial, b.ea));
        }
        for ins in &b.insns {
            if insn_budget == 0 {
                break;
            }
            for line in wire_insns(ins) {
                if insn_budget == 0 {
                    break;
                }
                insn_budget -= 1;
                out.push_str(&line);
                out.push('\n');
            }
        }
    }
    out
}

fn wire_insns(ins: &Minst) -> Vec<String> {
    let ea = ins.ea;
    let mut lines = Vec::new();
    let mut emit = |op: u32, dst: &str, l: &str, r: &str, meta: &str| {
        lines.push(format!("INSN {:x} {} {} {} {} {}", ea, op, dst, l, r, meta));
    };
    let opcode = || ins.op.mcode_t().unwrap_or(0);
    match ins.op {
        Mcode::Nop => emit(0, "z", "z", "z", ";S-,-,-"),
        Mcode::Mov => {
            let (Some(s), Some(d)) = (mop_token(&ins.operands[0]), mop_token(&ins.operands[1]))
            else {
                return lines;
            };
            let op = if ins.operands[0].is_const() { 3 } else { 4 }; // m_ldc / m_mov
            emit(
                op,
                &d,
                &s,
                "z",
                &role_meta(&[Some(&ins.operands[1]), Some(&ins.operands[0]), None]),
            );
        }
        Mcode::Neg
        | Mcode::Not
        | Mcode::Lnot
        | Mcode::Xds
        | Mcode::Xdu
        | Mcode::Low
        | Mcode::High
        | Mcode::Sets
        | Mcode::Fneg
        | Mcode::F2i
        | Mcode::F2u
        | Mcode::I2f
        | Mcode::U2f
        | Mcode::F2f => {
            let (Some(s), Some(d)) = (
                ins.operands.first().and_then(mop_token),
                ins.operands.get(1).and_then(mop_token),
            ) else {
                return lines;
            };
            emit(
                opcode(),
                &d,
                &s,
                "z",
                &role_meta(&[ins.operands.get(1), ins.operands.first(), None]),
            );
        }
        Mcode::Cmp => {
            let (Some(l), Some(r), Some(d)) = (
                ins.operands.first().and_then(mop_token),
                ins.operands.get(1).and_then(mop_token),
                ins.operands.get(2).and_then(mop_token),
            ) else {
                return lines;
            };
            let pred = CmpPred::from_code(
                ins.operands
                    .get(3)
                    .and_then(|o| o.const_value())
                    .unwrap_or(0),
            )
            .unwrap_or(CmpPred::Eq);
            emit(
                pred.setcc_mcode(),
                &d,
                &l,
                &r,
                &role_meta(&[
                    ins.operands.get(2),
                    ins.operands.first(),
                    ins.operands.get(1),
                ]),
            );
        }
        Mcode::Ldx => {
            let (Some(a), Some(off), Some(d)) = (
                ins.operands.first().and_then(mop_token),
                ins.operands.get(1).and_then(mop_token),
                ins.operands.get(2).and_then(mop_token),
            ) else {
                return lines;
            };
            emit(
                2,
                &d,
                &a,
                &off,
                &role_meta(&[
                    ins.operands.get(2),
                    ins.operands.first(),
                    ins.operands.get(1),
                ]),
            );
        }
        Mcode::Stx => {
            let (Some(v), Some(a), Some(off)) = (
                ins.operands.first().and_then(mop_token),
                ins.operands.get(1).and_then(mop_token),
                ins.operands.get(2).and_then(mop_token),
            ) else {
                return lines;
            };
            if a.starts_with('m') {
                emit(
                    1,
                    "z",
                    &v,
                    &a,
                    &role_meta(&[None, ins.operands.first(), ins.operands.get(1)]),
                );
            } else {
                emit(
                    1,
                    &off,
                    &v,
                    &a,
                    &role_meta(&[
                        ins.operands.get(2),
                        ins.operands.first(),
                        ins.operands.get(1),
                    ]),
                );
            }
        }
        Mcode::Jcnd => {
            let (Some(c), Some(t)) = (
                ins.operands.first().and_then(mop_token),
                ins.operands.get(1).and_then(target_token),
            ) else {
                return lines;
            };
            emit(
                0x2A,
                &t,
                &c,
                "z",
                &role_meta(&[ins.operands.get(1), ins.operands.first(), None]),
            );
        }
        Mcode::Jtbl => {
            let Some(scrut) = ins.operands.first().and_then(mop_token) else {
                return lines;
            };
            let cases = ins
                .operands
                .get(1)
                .and_then(mop_token)
                .unwrap_or_else(|| "c-".to_string());
            let fallback = ins
                .operands
                .get(2)
                .and_then(target_token)
                .unwrap_or_else(|| "z".to_string());
            emit(
                0x35,
                &fallback,
                &scrut,
                &cases,
                &role_meta(&[
                    ins.operands.get(2),
                    ins.operands.first(),
                    ins.operands.get(1),
                ]),
            );
        }
        Mcode::Ijmp => {
            let Some(target) = ins.operands.first().and_then(|o| target_token(o)) else {
                return lines;
            };
            let offset = ins
                .operands
                .get(1)
                .and_then(mop_token)
                .unwrap_or_else(|| "z".to_string());
            emit(
                0x36,
                "z",
                &target,
                &offset,
                &role_meta(&[None, ins.operands.first(), ins.operands.get(1)]),
            );
        }
        Mcode::Goto => {
            let Some(t) = ins.operands.first().and_then(target_token) else {
                return lines;
            };
            emit(
                0x37,
                "z",
                &t,
                "z",
                &role_meta(&[None, ins.operands.first(), None]),
            );
        }
        Mcode::Ret => {
            let (v, meta) = match ins.operands.first() {
                Some(op) => match mop_token(op) {
                    Some(t) => (t, role_meta(&[None, Some(op), None])),
                    None => return lines,
                },
                None => ("z".to_string(), ";S-,-,-".to_string()),
            };
            emit(0x3A, "z", &v, "z", &meta);
        }
        Mcode::Call | Mcode::Icall => {
            let Some(t) = ins.operands.first().and_then(target_token) else {
                return lines;
            };
            let branch_op = opcode();
            let has_ret = ins.def_index().is_some();
            let last = if has_ret {
                ins.operands.len() - 1
            } else {
                ins.operands.len()
            };
            for (i, arg) in ins.operands[1..last].iter().enumerate() {
                let Some(at) = mop_token(arg) else {
                    return lines;
                };
                emit(
                    4,
                    &format!("r{}.{}", 300 + i, arg.size.max(1)),
                    &at,
                    "z",
                    &role_meta(&[Some(arg), None, None]),
                );
            }
            if has_ret {
                let Some(d) = mop_token(&ins.operands[last]) else {
                    return lines;
                };
                emit(
                    branch_op,
                    &d,
                    &t,
                    "z",
                    &role_meta(&[Some(&ins.operands[last]), Some(&ins.operands[0]), None]),
                );
            } else {
                emit(
                    branch_op,
                    "z",
                    &t,
                    "z",
                    &role_meta(&[None, Some(&ins.operands[0]), None]),
                );
            }
        }
        Mcode::Push => {
            let Some(s) = ins.operands.first().and_then(mop_token) else {
                return lines;
            };
            emit(
                0x3B,
                "z",
                &s,
                "z",
                &role_meta(&[None, ins.operands.first(), None]),
            );
        }
        Mcode::Pop | Mcode::Und => {
            let Some(d) = ins.operands.first().and_then(mop_token) else {
                return lines;
            };
            emit(
                opcode(),
                &d,
                "z",
                "z",
                &role_meta(&[ins.operands.first(), None, None]),
            );
        }
        Mcode::Ext => {
            let (Some(in1), Some(in2), Some(out)) = (
                ins.operands.first().and_then(mop_token),
                ins.operands.get(1).and_then(mop_token),
                ins.operands.get(2).and_then(mop_token),
            ) else {
                return lines;
            };
            emit(
                0x3E,
                &out,
                &in1,
                &in2,
                &role_meta(&[
                    ins.operands.get(2),
                    ins.operands.first(),
                    ins.operands.get(1),
                ]),
            );
        }
        Mcode::Add
        | Mcode::Sub
        | Mcode::Mul
        | Mcode::Udiv
        | Mcode::Sdiv
        | Mcode::Umod
        | Mcode::Smod
        | Mcode::And
        | Mcode::Or
        | Mcode::Xor
        | Mcode::Shl
        | Mcode::Shr
        | Mcode::Sar
        | Mcode::Cfadd
        | Mcode::Ofadd
        | Mcode::Cfshl
        | Mcode::Cfshr
        | Mcode::Seto
        | Mcode::Setp
        | Mcode::Fadd
        | Mcode::Fsub
        | Mcode::Fmul
        | Mcode::Fdiv => {
            let (Some(l), Some(r), Some(d)) = (
                ins.operands.first().and_then(mop_token),
                ins.operands.get(1).and_then(mop_token),
                ins.operands.get(2).and_then(mop_token),
            ) else {
                return lines;
            };
            emit(
                opcode(),
                &d,
                &l,
                &r,
                &role_meta(&[
                    ins.operands.get(2),
                    ins.operands.first(),
                    ins.operands.get(1),
                ]),
            );
        }
        Mcode::Phi => {}
    }
    lines
}

/// Bridge from a database function to shim wire text:
/// `db` → `decompile_ir` → `microcode::lift_ir_with_syms_eas` →
/// `microcode::optimize` → [`wire_encode`].
pub fn encode_microcode_engine(
    db: &crate::model::Database,
    func: &crate::model::Function,
) -> String {
    encode_microcode_engine_with_syms(db, func, &db_symbol_map(db))
}

/// [`encode_microcode_engine`] with a hoisted database-wide symbol map.
pub fn encode_microcode_engine_with_syms(
    db: &crate::model::Database,
    func: &crate::model::Function,
    syms: &HashMap<String, u64>,
) -> String {
    let ir = super::decompile_ir(db, func);
    let eas = statement_eas(db, func, &ir);
    let mut mba = lift_ir_with_syms_eas(&ir, syms, &eas);
    optimize(&mut mba);
    wire_encode(&mba)
}

/// Wire text for an already-lifted `IrFunction` (tests and direct callers).
pub fn encode_microcode_ir_engine(ir: &IrFunction) -> String {
    let mut mba = lift_ir(ir);
    optimize(&mut mba);
    wire_encode(&mba)
}
