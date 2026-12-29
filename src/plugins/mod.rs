//! IDA/Hex-Rays-compatible plugin host.
//!
//! IDA `plugin_t` lifecycle (`init`/`run`/`term`, `wanted_name`, flags)
//! and the Hex-Rays decompiler plugin shape (`agree()` gate plus a
//! decompile hook that may rewrite the pseudocode lines) are mirrored
//! as Rust traits. Closed-source IDA C++ plugins cannot be loaded -
//! their ABI is C++-specific - so native plugins use the documented
//! C ABI in `native` (symbol `decompilationcraft_plugin_entry`).
//! Manifests (`*.dcplugin`) make plugins discoverable from a directory.

pub mod builtins;
pub mod native;
pub mod wine;

use crate::model::{Database, PseudoLine};
use std::path::PathBuf;

#[derive(Clone, Debug, Default)]
pub struct PluginContext {
    pub database: String,
    pub path: String,
    pub arch: String,
    pub format: String,
    pub functions: usize,
    pub isa: String,
    /// (address, name) symbols for plugins that resolve names (Wine shim).
    pub symbols: Vec<(u64, String)>,
    /// (address, bytes) memory snapshot for the Wine shim, capped at 8 MiB.
    pub memory: Vec<(u64, Vec<u8>)>,
    /// (address, comment) from instructions and DWARF line info.
    pub comments: Vec<(u64, String)>,
    /// (from, to, type) xrefs; type 1 = code (target in a function), 0 = data.
    pub xrefs: Vec<(u64, u64, u8)>,
    /// (start, end, perm, name) segments; perm = read(4)|write(2)|exec(1).
    pub segments: Vec<(u64, u64, u32, String)>,
    /// (is64, is_be, min_ea, max_ea, entry) for the Wine shim seed.
    pub dbinfo: (bool, bool, u64, u64, u64),
    /// (start, end, name) per function, for the Wine shim `func` seed lines.
    pub func_ranges: Vec<(u64, u64, String)>,
    /// (addr, len, mnemonic, operands) for every instruction, capped
    /// at 200_000 entries, for the Wine shim heads/insn queries.
    pub heads: Vec<(u64, u32, String, String)>,
    /// (func addr, microcode wire text) for the Wine shim
    /// `api microcode` verb, total capped at 16 MiB. Wire format
    /// (`encode_microcode` below): one line per IR block/insn,
    /// `BLOCK <serial_dec> <ea_hex> [P<pred_serials>] [S<succ_serials>]`
    /// / `INSN <ea_hex> <mcode_dec> <dst> <lhs> <rhs>`,
    /// mcode = numeric Hex-Rays `mcode_t`
    /// (hexrays.hpp enum), operands `z` (mop_z) / `r<regno>.<size>`
    /// (mop_r, dec) / `n<imm64_hex>` (mop_n) / `m<ea_hex>.<size>`
    /// (absolute memory = mop_v global at ea). dst/lhs/rhs follow
    /// Hex-Rays operand roles per opcode (mov/ldc: lhs->dst;
    /// binops: lhs,rhs->dst; ldx: lhs=addr,rhs=offset->dst;
    /// stx: lhs=value,rhs=base,dst=offset; call: lhs=target
    /// ->dst(ret); goto: lhs=target; jcnd: dst=target, lhs=condition
    /// (hexrays.hpp:669, :682); unops: lhs=source -> dst(ret)).
    /// Seeded by default from `decompilers::microcode` (typed `Mba` ->
    /// optimized -> `wire_encode`, with an additive 7th `;S...` size/sign
    /// token ignored by the old shim; `Mcode::Phi` has no SDK `mcode_t` and
    /// is skipped); `DC_MICROCODE_ENGINE=0` restores the legacy encoder.
    pub microcode: Vec<(u64, String)>,
    /// (func addr, pseudocode `plain()` lines joined with `\n`), total
    /// capped at 16 MiB, for the Wine shim `decompile_text` query.
    pub pseudocode: Vec<(u64, String)>,
    /// Current cursor ea seeded to the Wine shim (`cursor <hex>`); 0.
    pub cursor_ea: u64,
}

impl PluginContext {
    pub fn from_db(db: &Database) -> Self {
        Self {
            database: db.title.clone(),
            path: db
                .path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            arch: db.arch.clone(),
            format: db.format.clone(),
            functions: db.functions.len(),
            isa: db.isa.clone(),
            symbols: {
                let mut v: Vec<(u64, String)> = db
                    .functions
                    .iter()
                    .map(|f| (f.addr, f.name.clone()))
                    .collect();
                for imp in &db.imports {
                    if let Some(a) = imp.addr {
                        v.push((a, imp.name.clone()));
                    }
                }
                v
            },
            memory: {
                const CAP: usize = 8 * 1024 * 1024;
                let mut v: Vec<(u64, Vec<u8>)> = Vec::new();
                let mut total: usize = 0;
                for seg in &db.segments {
                    if seg.data.len() > CAP.saturating_sub(total) {
                        continue;
                    }
                    total += seg.data.len();
                    v.push((seg.addr, seg.data.clone()));
                }
                v
            },
            comments: {
                let mut v: Vec<(u64, String)> = Vec::new();
                for f in &db.functions {
                    for ins in &f.instructions {
                        if let Some(c) = &ins.comment {
                            v.push((ins.addr, c.clone()));
                        }
                    }
                }
                let mut line_info: Vec<(u64, String)> =
                    db.line_info.iter().map(|(a, t)| (*a, t.clone())).collect();
                line_info.sort_by(|a, b| a.0.cmp(&b.0));
                v.extend(line_info);
                v
            },
            xrefs: {
                let mut v: Vec<(u64, u64, u8)> = Vec::new();
                for f in &db.functions {
                    for ins in &f.instructions {
                        if let Some(target) = ins.target {
                            let ty = if db
                                .functions
                                .iter()
                                .any(|cf| target >= cf.addr && target < cf.end)
                            {
                                1
                            } else {
                                0
                            };
                            v.push((ins.addr, target, ty));
                        }
                    }
                }
                v
            },
            segments: db
                .segments
                .iter()
                .map(|seg| {
                    (
                        seg.addr,
                        seg.end(),
                        4u32 | if seg.writable { 2 } else { 0 }
                            | if seg.executable { 1 } else { 0 },
                        seg.name.clone(),
                    )
                })
                .collect(),
            dbinfo: {
                let isa = db.isa.to_lowercase();
                let is64 = isa.contains("64") || isa.ends_with("64");
                let is_be = matches!(
                    isa.as_str(),
                    "mipsbe" | "aarch64be" | "ppc32" | "ppc64" | "s390x"
                ) || isa.ends_with("be");
                let min_ea = db.segments.iter().map(|s| s.addr).min().unwrap_or(0);
                let max_ea = db.segments.iter().map(|s| s.end()).max().unwrap_or(0);
                (is64, is_be, min_ea, max_ea, db.entry)
            },
            func_ranges: db
                .functions
                .iter()
                .map(|f| (f.addr, f.end, f.name.clone()))
                .collect(),
            heads: {
                const CAP: usize = 200_000;
                let mut v: Vec<(u64, u32, String, String)> = Vec::new();
                'funcs: for f in &db.functions {
                    for (idx, ins) in f.instructions.iter().enumerate() {
                        if v.len() >= CAP {
                            break 'funcs;
                        }
                        let len = if ins.bytes.is_empty() {
                            f.instructions
                                .get(idx + 1)
                                .map(|n| n.addr)
                                .filter(|a| *a > ins.addr)
                                .or_else(|| (f.end > ins.addr).then_some(f.end))
                                .map(|a| (a - ins.addr) as u32)
                                .unwrap_or(0)
                        } else {
                            ins.bytes.len() as u32
                        };
                        v.push((ins.addr, len, ins.mnemonic.clone(), ins.operands.clone()));
                    }
                }
                v
            },
            pseudocode: {
                const CAP: usize = 16 * 1024 * 1024;
                let mut v: Vec<(u64, String)> = Vec::new();
                let mut total: usize = 0;
                for f in &db.functions {
                    let text = f
                        .pseudo
                        .iter()
                        .map(|l| l.plain())
                        .collect::<Vec<_>>()
                        .join("\n");
                    if text.len() > CAP.saturating_sub(total) {
                        continue;
                    }
                    total += text.len();
                    v.push((f.addr, text));
                }
                v
            },
            microcode: {
                const CAP: usize = 16 * 1024 * 1024;
                let mut v: Vec<(u64, String)> = Vec::new();
                let mut total: usize = 0;
                // Symbol map is database-wide: building it per function
                // is O(functions^2) inserts on a large binary.
                let syms = sym_map(db);
                // Real plugin `api microcode` calls are seeded from the
                // typed microcode engine by default; DC_MICROCODE_ENGINE=0
                // selects the legacy single-pass wire encoder. The legacy
                // `encode_microcode_ir`/`encode_microcode` entry points
                // stay unchanged for exact-wire compatibility tests.
                let engine = std::env::var("DC_MICROCODE_ENGINE")
                    .map(|v| v != "0")
                    .unwrap_or(true);
                for f in &db.functions {
                    let text = if engine {
                        crate::decompilers::microcode::encode_microcode_engine_with_syms(
                            db, f, &syms,
                        )
                    } else {
                        encode_microcode_with_syms(db, f, &syms)
                    };
                    if text.len() > CAP.saturating_sub(total) {
                        continue;
                    }
                    total += text.len();
                    v.push((f.addr, text));
                }
                v
            },
            cursor_ea: 0,
        }
    }
}

// ---- Microcode wire encoding: host IR -> Hex-Rays-shaped text ----
//
// `encode_microcode` lowers each function's IR (`decompile_ir`)
// into the wire text carried by `PluginContext::microcode` and
// answered by the Wine host as `api microcode <ea>` (see
// `PluginContext::microcode` for the line/token grammar). Opcode
// numbers are the numeric Hex-Rays `mcode_t` enum (hexrays.hpp:
// m_nop=0, m_stx=1, m_ldx=2, m_ldc=3, m_mov=4, m_neg=5, m_lnot=6,
// m_bnot=7, m_add=0x0C, m_sub=0x0D, m_mul=0x0E, m_udiv=0x0F,
// m_sdiv=0x10, m_umod=0x11, m_smod=0x12, m_or=0x13, m_and=0x14,
// m_xor=0x15, m_shl=0x16, m_shr=0x17, m_sar=0x18, m_setnz=0x20 ..
// m_setle=0x29, m_jcnd=0x2A, m_goto=0x37, m_call=0x38, m_ret=0x3A),
// plus the full SDK opcode table used by the typed engine (m_xds=0x08 ..
// m_high=0x0B, carry/flag m_cfadd=0x19 .. m_setp=0x1F, m_jtbl=0x35,
// m_ijmp=0x36, m_icall=0x39, m_push=0x3B .. m_ext=0x3E, and the FP group
// m_f2i=0x3F .. m_fdiv=0x48).
//
// IR -> microcode mapping (per statement; nested `IrExpr` trees are
// flattened into preceding insns writing fresh temp registers
// r200+, assignments write the real destination register):
//   Assign(dst, Imm)        -> m_ldc  dst, n<imm>
//   Assign(dst, BinOp)      -> m_<binop> dst, lhs, rhs (comparisons
//                              become the matching m_setcc value insn)
//   Assign(dst, Load/Deref) -> m_ldx  dst, addr[, offset]
//   Assign(dst, other)      -> m_mov  dst, src
//   Store / Assign(Mem dst) -> m_stx  offset, value, base
//                              (base-less: rhs = m<ea>.size, dst = z)
//   Call(target, args, ret) -> m_mov r300+i, arg_i (per arg), then
//                              m_call ret|z, target
//   Branch(None, target)    -> m_goto z, m<target_ea>, z
//   Branch(Some(cond), tgt) -> m_setcc tmp, lhs, rhs; m_jcnd
//                              m<target_ea>, tmp, z (cond text parsed
//                              best-effort; unparsed cond tests its token)
//   Switch(scrut, cases, d) -> per case m_setz tmp, scrut, value;
//                              m_jcnd m<case_ea>, tmp, z; then
//                              m_goto z, m<default_ea>, z when a default
//                              exists (else fallthrough; empty switch
//                              with no default is one m_nop)
//   Return(Some(v))         -> m_ret  z, v, z   (l carries the value)
//   Return(None)            -> m_ret  z, z, z
//   Phi(dst, args)          -> m_mov  dst, args[0] (SSA phi collapsed)
//   Raw("a = -b"|"a = !b"|"a = ~b") -> m_neg/m_lnot/m_bnot dst, b, z
//   Raw("a = b <op> c")     -> m_add/sub/mul/sdiv/smod/and/or/xor/
//                              shl/shr dst, b, c; other Raw -> m_nop
//   Label / Nop             -> no insn (block boundaries are BLOCKs)
//   Select                  -> then-arm only (cond dropped)
//   Cast (int widen/narrow) -> m_xds/m_xdu (widening) or m_low (narrow);
//                              same-width keeps the inner operand
//   Cast (fp<->int/float)   -> m_i2f/m_u2f/m_f2i/m_f2u/m_f2f
//   BinOp/UnOp on F32/F64   -> m_fadd/m_fsub/m_fmul/m_fdiv/m_fneg
//   Call(indirect target)   -> m_mov r300+i arg setup + m_icall (0x39)
//   AddrOf                  -> inner operand token
//   Call expr               -> m_call into a fresh temp
// Register numbers: canonical x86-64/AArch64 names map to their
// physical index (rax/eax/ax/al=0, rbx=1, ..., r15=15, x0..x30/w0 =
// index, xmmN=64+N); any other name (variables, temps from the
// lifter) gets a stable per-function synthetic number from 100 in
// first-appearance order, size 8 unless a typed context says
// otherwise. Unknown `Expr`/`Unknown` strings that are neither a
// plain number nor a plain identifier lower to `n0`.
// Insn ea = the enclosing wire block's ea (IrStmt carries no ea).
// At most 8192 insns per function are emitted (documented cap).
//
// Wire blocks (one `BLOCK <serial> <ea> [P...] [S...]` line each,
// serials in layout order, which is how the shim builder chains
// nextb/prevb): a new block opens at each `IrBlock`, before a
// `Label` that is not leading/consecutive in the current block, and
// after a `Branch`/`Return` terminator when more statements follow in
// the same `IrBlock` (the `cfg::build_cfg` splitting rules, minus its
// `Raw` reclassification: `Raw` goto/if-goto/return text still
// lowers through `raw()` above, so the current one-block producers
// still emit a single block). A branch target resolves, first
// definition wins, by `IrBlock` name or by any `Label` name to the
// ea of the wire block it opens (the owning `IrBlock`'s addr, the
// function ea when `None`); unresolved targets use the function ea.
// For multi-block output, each `BLOCK` line carries additive
// `P<serial,...>` / `S<serial,...>` fields (comma-separated decimal
// wire serials, `-` when empty) derived from m_jcnd/m_goto targets
// plus fallthrough to the next wire block in layout order (IR
// conditional branches carry no explicit false target); predecessors
// are the inverse, deduplicated and sorted, capped at MC_MAX_EDGES.
// Older shims ignore the extra tokens. A single `IrBlock` with no
// internal label/terminator split
// emits exactly the one `BLOCK 0` text it did before multi-block
// support (no P/S fields).

const MC_NOP: u32 = 0;
const MC_STX: u32 = 1;
const MC_LDX: u32 = 2;
const MC_LDC: u32 = 3;
const MC_MOV: u32 = 4;
const MC_NEG: u32 = 5;
const MC_LNOT: u32 = 6;
const MC_BNOT: u32 = 7;
const MC_ADD: u32 = 0x0C;
const MC_SUB: u32 = 0x0D;
const MC_MUL: u32 = 0x0E;
const MC_UDIV: u32 = 0x0F;
const MC_SDIV: u32 = 0x10;
const MC_UMOD: u32 = 0x11;
const MC_SMOD: u32 = 0x12;
const MC_OR: u32 = 0x13;
const MC_AND: u32 = 0x14;
const MC_XOR: u32 = 0x15;
const MC_SHL: u32 = 0x16;
const MC_SHR: u32 = 0x17;
const MC_SAR: u32 = 0x18;
const MC_XDS: u32 = 0x08;
const MC_XDU: u32 = 0x09;
const MC_LOW: u32 = 0x0A;
#[allow(dead_code)]
const MC_HIGH: u32 = 0x0B;
#[allow(dead_code)]
const MC_CFADD: u32 = 0x19;
#[allow(dead_code)]
const MC_OFADD: u32 = 0x1A;
#[allow(dead_code)]
const MC_CFSHL: u32 = 0x1B;
#[allow(dead_code)]
const MC_CFSHR: u32 = 0x1C;
#[allow(dead_code)]
const MC_SETS: u32 = 0x1D;
#[allow(dead_code)]
const MC_SETO: u32 = 0x1E;
#[allow(dead_code)]
const MC_SETP: u32 = 0x1F;
const MC_SETNZ: u32 = 0x20;
const MC_SETZ: u32 = 0x21;
const MC_SETAE: u32 = 0x22;
const MC_SETB: u32 = 0x23;
const MC_SETA: u32 = 0x24;
const MC_SETBE: u32 = 0x25;
const MC_SETG: u32 = 0x26;
const MC_SETGE: u32 = 0x27;
const MC_SETL: u32 = 0x28;
const MC_SETLE: u32 = 0x29;
const MC_JCND: u32 = 0x2A;
#[allow(dead_code)]
const MC_JTBL: u32 = 0x35;
#[allow(dead_code)]
const MC_IJMP: u32 = 0x36;
const MC_GOTO: u32 = 0x37;
const MC_CALL: u32 = 0x38;
const MC_ICALL: u32 = 0x39;
const MC_RET: u32 = 0x3A;
#[allow(dead_code)]
const MC_PUSH: u32 = 0x3B;
#[allow(dead_code)]
const MC_POP: u32 = 0x3C;
#[allow(dead_code)]
const MC_UND: u32 = 0x3D;
#[allow(dead_code)]
const MC_EXT: u32 = 0x3E;
const MC_F2I: u32 = 0x3F;
const MC_F2U: u32 = 0x40;
const MC_I2F: u32 = 0x41;
const MC_U2F: u32 = 0x42;
const MC_F2F: u32 = 0x43;
const MC_FNEG: u32 = 0x44;
const MC_FADD: u32 = 0x45;
const MC_FSUB: u32 = 0x46;
const MC_FMUL: u32 = 0x47;
const MC_FDIV: u32 = 0x48;
const MC_MAX_EDGES: usize = 8;

fn mc_binop(op: &crate::ir::BinOp) -> u32 {
    use crate::ir::BinOp::*;
    match op {
        Add => MC_ADD,
        Sub => MC_SUB,
        Mul => MC_MUL,
        Div => MC_SDIV,
        Rem => MC_SMOD,
        And => MC_AND,
        Or => MC_OR,
        Xor => MC_XOR,
        Shl => MC_SHL,
        Shr => MC_SHR,
        AShr => MC_SAR,
        Eq => MC_SETZ,
        Ne => MC_SETNZ,
        Lt => MC_SETL,
        Le => MC_SETLE,
        Gt => MC_SETG,
        Ge => MC_SETGE,
        Ult => MC_SETB,
        Ule => MC_SETBE,
        Ugt => MC_SETA,
        Uge => MC_SETAE,
    }
}

fn mc_is_float_ty(ty: &crate::ir::IrType) -> bool {
    matches!(ty, crate::ir::IrType::F32 | crate::ir::IrType::F64)
}

fn mc_ty_signed(ty: &crate::ir::IrType) -> bool {
    matches!(
        ty,
        crate::ir::IrType::I8
            | crate::ir::IrType::I16
            | crate::ir::IrType::I32
            | crate::ir::IrType::I64
    )
}

fn mc_value_ty(v: &crate::ir::IrValue) -> Option<crate::ir::IrType> {
    use crate::ir::IrValue::*;
    match v {
        Typed { ty, .. } => Some(*ty),
        Tree(e) => mc_expr_ty(e),
        _ => None,
    }
}

fn mc_expr_ty(e: &crate::ir::IrExpr) -> Option<crate::ir::IrType> {
    use crate::ir::{IrExpr::*, IrType};
    match e {
        Val(v) => mc_value_ty(v),
        BinOp { op, lhs, rhs } => {
            if op.is_comparison() {
                Some(IrType::Bool)
            } else {
                mc_expr_ty(lhs).or_else(|| mc_expr_ty(rhs))
            }
        }
        UnOp { op, expr } => match op {
            crate::ir::UnOp::Not => Some(IrType::Bool),
            crate::ir::UnOp::AddrOf => Some(IrType::Ptr),
            crate::ir::UnOp::Neg | crate::ir::UnOp::BNot => mc_expr_ty(expr),
            crate::ir::UnOp::Deref => None,
        },
        Cast { ty, .. } => Some(*ty),
        Select { then, els, .. } => mc_expr_ty(then).or_else(|| mc_expr_ty(els)),
        Load { ty, .. } => Some(*ty),
        Call { .. } => None,
    }
}

fn mc_fp_binop(op: &crate::ir::BinOp) -> u32 {
    use crate::ir::BinOp::*;
    match op {
        Add => MC_FADD,
        Sub => MC_FSUB,
        Mul => MC_FMUL,
        Div => MC_FDIV,
        _ => mc_binop(op),
    }
}

fn mc_direct_call_target(v: &crate::ir::IrValue) -> bool {
    use crate::ir::IrValue::*;
    match v {
        Imm(_) | Sym(_) => true,
        Typed { inner, .. } => mc_direct_call_target(inner),
        _ => false,
    }
}

fn mc_tok_size(tok: &str) -> u8 {
    tok.rsplit_once('.')
        .and_then(|(_, s)| s.parse::<u8>().ok())
        .filter(|s| *s > 0)
        .unwrap_or(8)
}

/// Canonical (regno, size) for a register name; synthetic regnos
/// from `next` (starting at 100) for any other name.
fn mc_reg_info(
    name: &str,
    assigned: &mut std::collections::HashMap<String, i32>,
    next: &mut i32,
) -> (i32, u8) {
    let n = name.trim().to_lowercase();
    let x86: &[(u8, &str)] = &[
        (0, "rax"),
        (0, "rbx"),
        (0, "rcx"),
        (0, "rdx"),
        (0, "rsi"),
        (0, "rdi"),
        (0, "rbp"),
        (0, "rsp"),
    ];
    let _ = x86;
    match n.as_str() {
        "rax" | "eax" | "ax" | "al" | "ah" => {
            return (
                0,
                match n.as_str() {
                    "rax" => 8,
                    "eax" => 4,
                    "ax" => 2,
                    _ => 1,
                },
            );
        }
        "rbx" | "ebx" | "bx" | "bl" | "bh" => {
            return (
                1,
                match n.as_str() {
                    "rbx" => 8,
                    "ebx" => 4,
                    "bx" => 2,
                    _ => 1,
                },
            );
        }
        "rcx" | "ecx" | "cx" | "cl" | "ch" => {
            return (
                2,
                match n.as_str() {
                    "rcx" => 8,
                    "ecx" => 4,
                    "cx" => 2,
                    _ => 1,
                },
            );
        }
        "rdx" | "edx" | "dx" | "dl" | "dh" => {
            return (
                3,
                match n.as_str() {
                    "rdx" => 8,
                    "edx" => 4,
                    "dx" => 2,
                    _ => 1,
                },
            );
        }
        "rsi" | "esi" | "si" | "sil" => {
            return (
                4,
                match n.as_str() {
                    "rsi" => 8,
                    "esi" => 4,
                    "si" => 2,
                    _ => 1,
                },
            );
        }
        "rdi" | "edi" | "di" | "dil" => {
            return (
                5,
                match n.as_str() {
                    "rdi" => 8,
                    "edi" => 4,
                    "di" => 2,
                    _ => 1,
                },
            );
        }
        "rbp" | "ebp" | "bp" | "bpl" => {
            return (
                6,
                match n.as_str() {
                    "rbp" => 8,
                    "ebp" => 4,
                    "bp" => 2,
                    _ => 1,
                },
            );
        }
        "rsp" | "esp" | "sp" => return (7, if n == "rsp" { 8 } else { 4 }),
        "rip" => return (16, 8),
        "eip" => return (16, 4),
        "xzr" => return (32, 8),
        "wzr" => return (32, 4),
        _ => {}
    }
    if let Some(rest) = n.strip_prefix("r").or_else(|| n.strip_prefix('r')) {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        let suffix = &rest[digits.len()..];
        if !digits.is_empty() && matches!(suffix, "" | "b" | "w" | "d" | "l") {
            if let Ok(d) = digits.parse::<i32>() {
                if (8..=15).contains(&d) {
                    let sz = match suffix {
                        "b" | "l" => 1,
                        "w" => 2,
                        "d" => 4,
                        _ => 8,
                    };
                    return (d, sz);
                }
            }
        }
    }
    if let Some(rest) = n.strip_prefix("xmm") {
        if let Ok(d) = rest.parse::<i32>() {
            return (64 + d, 16);
        }
    }
    if let Some(rest) = n.strip_prefix('x') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(d) = rest.parse::<i32>() {
                if d <= 30 {
                    return (d, 8);
                }
            }
        }
    }
    if let Some(rest) = n.strip_prefix('w') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(d) = rest.parse::<i32>() {
                if d <= 30 {
                    return (d, 4);
                }
            }
        }
    }
    if let Some(v) = assigned.get(&n) {
        return (*v, 8);
    }
    let v = *next;
    *next += 1;
    assigned.insert(n, v);
    (v, 8)
}

struct McEnc {
    syms: std::collections::HashMap<String, u64>,
    blocks: std::collections::HashMap<String, u64>,
    block_serials: std::collections::HashMap<String, usize>,
    assigned: std::collections::HashMap<String, i32>,
    next_reg: i32,
    next_tmp: i32,
    cur: Vec<String>,
    cur_succ: Vec<usize>,
    cur_terminates: bool,
    block_ea: u64,
    func_ea: u64,
    budget: usize,
}

impl McEnc {
    fn emit(&mut self, op: u32, dst: &str, l: &str, r: &str) {
        if self.budget == 0 {
            return;
        }
        self.budget -= 1;
        self.cur.push(format!(
            "INSN {:x} {} {} {} {}",
            self.block_ea, op, dst, l, r
        ));
    }

    fn reg_tok(&mut self, name: &str, size: Option<u8>) -> String {
        let (no, sz) = mc_reg_info(name, &mut self.assigned, &mut self.next_reg);
        let s = size.filter(|v| *v > 0).unwrap_or(sz);
        format!("r{}.{}", no, s)
    }

    fn tmp_tok(&mut self, size: u8) -> String {
        let no = self.next_tmp;
        self.next_tmp += 1;
        format!("r{}.{}", no, if size == 0 { 8 } else { size })
    }

    fn imm_tok(v: i64) -> String {
        format!("n{:x}", v as u64)
    }

    fn mem_tok(ea: u64, size: u8) -> String {
        format!("m{:x}.{}", ea, if size == 0 { 8 } else { size })
    }

    fn branch_target(&mut self, name: &str) -> String {
        let ea = self.blocks.get(name).copied().unwrap_or(self.func_ea);
        let serial = self.block_serials.get(name).copied().unwrap_or(0);
        self.cur_succ.push(serial);
        Self::mem_tok(ea, 8)
    }

    fn simple_tok(&mut self, s: &str, hint: Option<u8>) -> String {
        let t = s.trim().trim_end_matches(';').trim();
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            if let Ok(v) = i64::from_str_radix(hex, 16) {
                return Self::imm_tok(v);
            }
        }
        if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
            if let Ok(v) = i64::from_str_radix(hex, 16) {
                return Self::imm_tok(v.wrapping_neg());
            }
        }
        if let Ok(v) = t.parse::<i64>() {
            return Self::imm_tok(v);
        }
        if let Some(ea) = self.syms.get(t) {
            return Self::mem_tok(*ea, hint.unwrap_or(8));
        }
        if !t.is_empty()
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return self.reg_tok(t, hint);
        }
        "n0".to_string()
    }

    fn value_tok(&mut self, v: &crate::ir::IrValue, hint: Option<u8>) -> String {
        self.value_tok_fp(v, hint, false)
    }

    fn value_tok_fp(&mut self, v: &crate::ir::IrValue, hint: Option<u8>, fp: bool) -> String {
        use crate::ir::IrValue::*;
        match v {
            Reg(r) => self.reg_tok(r, hint),
            Imm(i) => Self::imm_tok(*i),
            Sym(s) => match self.syms.get(s) {
                Some(ea) => Self::mem_tok(*ea, hint.unwrap_or(8)),
                None => self.reg_tok(s, hint),
            },
            Mem { base, offset, size } => {
                let sz = if *size > 0 { *size } else { hint.unwrap_or(8) };
                match base {
                    None => Self::mem_tok(*offset as u64, sz),
                    Some(b) => {
                        let bt = self.value_tok(b, Some(8));
                        let tmp = self.tmp_tok(sz);
                        let ot = Self::imm_tok(*offset);
                        self.emit(MC_LDX, &tmp, &bt, &ot);
                        tmp
                    }
                }
            }
            Expr(s) | Unknown(s) => self.simple_tok(s, hint),
            Typed { ty, inner } => {
                let sz = ty.bytes();
                let h = if sz > 0 { Some(sz) } else { hint };
                let tfp = mc_is_float_ty(ty) || fp;
                match inner.as_ref() {
                    Tree(e) => self.expr_tok_fp(e, h, tfp),
                    _ => self.value_tok_fp(inner, h, tfp),
                }
            }
            Tree(e) => self.expr_tok_fp(e, hint, fp),
        }
    }

    fn expr_tok(&mut self, e: &crate::ir::IrExpr, hint: Option<u8>) -> String {
        self.expr_tok_fp(e, hint, false)
    }

    fn expr_tok_fp(&mut self, e: &crate::ir::IrExpr, hint: Option<u8>, fp: bool) -> String {
        use crate::ir::IrExpr::*;
        match e {
            Val(v) => self.value_tok_fp(v, hint, fp),
            BinOp { op, lhs, rhs } => {
                let fp_ty = mc_expr_ty(lhs)
                    .filter(mc_is_float_ty)
                    .or_else(|| mc_expr_ty(rhs).filter(mc_is_float_ty));
                let op_fp = fp || fp_ty.is_some();
                let h = if op_fp {
                    hint.or_else(|| fp_ty.map(|t| t.bytes()))
                } else {
                    hint
                };
                let lt = self.expr_tok_fp(lhs, h, op_fp);
                let rt = self.expr_tok_fp(rhs, h, op_fp);
                let tmp = self.tmp_tok(h.unwrap_or(8));
                let code = if op_fp { mc_fp_binop(op) } else { mc_binop(op) };
                self.emit(code, &tmp, &lt, &rt);
                tmp
            }
            UnOp { op, expr } => {
                use crate::ir::UnOp::*;
                let fp_ty = mc_expr_ty(expr).filter(mc_is_float_ty);
                let op_fp = fp || fp_ty.is_some();
                let h = if op_fp {
                    hint.or_else(|| fp_ty.map(|t| t.bytes()))
                } else {
                    hint
                };
                match op {
                    Deref => {
                        let at = self.expr_tok(expr, h);
                        let tmp = self.tmp_tok(h.unwrap_or(8));
                        self.emit(MC_LDX, &tmp, &at, "z");
                        tmp
                    }
                    AddrOf => self.expr_tok(expr, h),
                    Neg => {
                        let t = self.expr_tok_fp(expr, h, op_fp);
                        let tmp = self.tmp_tok(h.unwrap_or(8));
                        let code = if op_fp { MC_FNEG } else { MC_NEG };
                        self.emit(code, &tmp, &t, "z");
                        tmp
                    }
                    Not => {
                        let t = self.expr_tok(expr, h);
                        let tmp = self.tmp_tok(h.unwrap_or(8));
                        self.emit(MC_LNOT, &tmp, &t, "z");
                        tmp
                    }
                    BNot => {
                        let t = self.expr_tok(expr, h);
                        let tmp = self.tmp_tok(h.unwrap_or(8));
                        self.emit(MC_BNOT, &tmp, &t, "z");
                        tmp
                    }
                }
            }
            Cast { ty, expr } => {
                let dst_sz = ty.bytes();
                if dst_sz == 0 {
                    return self.expr_tok_fp(expr, hint, fp);
                }
                let dst_fp = mc_is_float_ty(ty);
                let dst_signed = mc_ty_signed(ty);
                let src_ty = mc_expr_ty(expr);
                let src_fp = src_ty.as_ref().is_some_and(mc_is_float_ty) || fp;
                let src_signed = src_ty.as_ref().map(mc_ty_signed).unwrap_or(false);
                let sh = src_ty.map(|t| t.bytes()).filter(|s| *s > 0).or(hint);
                let inner = self.expr_tok_fp(expr, sh, src_fp);
                let src_sz = src_ty
                    .map(|t| t.bytes())
                    .filter(|s| *s > 0)
                    .unwrap_or_else(|| mc_tok_size(&inner));
                let code = match (src_fp, dst_fp) {
                    (true, true) if src_sz != dst_sz => MC_F2F,
                    (true, false) => {
                        if dst_signed {
                            MC_F2I
                        } else {
                            MC_F2U
                        }
                    }
                    (false, true) => {
                        if src_signed {
                            MC_I2F
                        } else {
                            MC_U2F
                        }
                    }
                    (false, false) if dst_sz > src_sz => {
                        if src_signed {
                            MC_XDS
                        } else {
                            MC_XDU
                        }
                    }
                    (false, false) if dst_sz < src_sz => MC_LOW,
                    _ => return inner,
                };
                let tmp = self.tmp_tok(dst_sz);
                self.emit(code, &tmp, &inner, "z");
                tmp
            }
            Select { then, .. } => self.expr_tok_fp(then, hint, fp),
            Load { addr, ty } => {
                let at = self.expr_tok(addr, hint);
                let sz = ty.bytes();
                let sz = if sz > 0 { sz } else { hint.unwrap_or(8) };
                let tmp = self.tmp_tok(sz);
                self.emit(MC_LDX, &tmp, &at, "z");
                tmp
            }
            Call { func, args } => {
                let ft = self.expr_tok(func, hint);
                for (i, a) in args.iter().enumerate() {
                    let at = self.expr_tok(a, None);
                    let ar = format!("r{}.8", 300 + i);
                    self.emit(MC_MOV, &ar, &at, "z");
                }
                let tmp = self.tmp_tok(hint.unwrap_or(8));
                let direct =
                    matches!(func.as_ref(), crate::ir::IrExpr::Val(v) if mc_direct_call_target(v));
                let code = if direct { MC_CALL } else { MC_ICALL };
                self.emit(code, &tmp, &ft, "z");
                tmp
            }
        }
    }

    fn dst_tok(&mut self, v: &crate::ir::IrValue) -> String {
        use crate::ir::IrValue::*;
        match v {
            Reg(r) => self.reg_tok(r, None),
            Imm(i) => Self::imm_tok(*i),
            Sym(s) => match self.syms.get(s) {
                Some(ea) => Self::mem_tok(*ea, 8),
                None => self.reg_tok(s, None),
            },
            Typed { inner, .. } => self.dst_tok(inner),
            Tree(e) => self.expr_tok(e, None),
            _ => self.value_tok(v, None),
        }
    }

    fn assign(&mut self, dst: &crate::ir::IrValue, src: &crate::ir::IrValue) {
        use crate::ir::{IrExpr, IrValue};
        if let IrValue::Mem { base, offset, size } = dst {
            let sz = if *size > 0 { *size } else { 8 };
            let st = self.value_tok(src, Some(sz));
            match base {
                None => {
                    let mt = Self::mem_tok(*offset as u64, sz);
                    self.emit(MC_STX, "z", &st, &mt);
                }
                Some(b) => {
                    let bt = self.value_tok(b, Some(8));
                    let ot = Self::imm_tok(*offset);
                    self.emit(MC_STX, &ot, &st, &bt);
                }
            }
            return;
        }
        let d = self.dst_tok(dst);
        match src {
            IrValue::Tree(e) => match &**e {
                IrExpr::BinOp { op, lhs, rhs } => {
                    let fp_ty = mc_expr_ty(lhs)
                        .filter(mc_is_float_ty)
                        .or_else(|| mc_expr_ty(rhs).filter(mc_is_float_ty));
                    let op_fp = fp_ty.is_some();
                    let h = fp_ty.map(|t| t.bytes());
                    let lt = self.expr_tok_fp(lhs, h, op_fp);
                    let rt = self.expr_tok_fp(rhs, h, op_fp);
                    let code = if op_fp { mc_fp_binop(op) } else { mc_binop(op) };
                    self.emit(code, &d, &lt, &rt);
                }
                IrExpr::Load { addr, .. } => {
                    let at = self.expr_tok(addr, None);
                    self.emit(MC_LDX, &d, &at, "z");
                }
                IrExpr::UnOp {
                    op: crate::ir::UnOp::Deref,
                    expr,
                } => {
                    let at = self.expr_tok(expr, None);
                    self.emit(MC_LDX, &d, &at, "z");
                }
                _ => {
                    let t = self.expr_tok(e, None);
                    if t != d {
                        self.emit(MC_MOV, &d, &t, "z");
                    }
                }
            },
            IrValue::Imm(i) => {
                let t = Self::imm_tok(*i);
                self.emit(MC_LDC, &d, &t, "z");
            }
            IrValue::Mem { base, offset, size } => {
                let sz = if *size > 0 { *size } else { 8 };
                match base {
                    None => {
                        let mt = Self::mem_tok(*offset as u64, sz);
                        self.emit(MC_LDX, &d, &mt, "z");
                    }
                    Some(b) => {
                        let bt = self.value_tok(b, Some(8));
                        let ot = Self::imm_tok(*offset);
                        self.emit(MC_LDX, &d, &bt, &ot);
                    }
                }
            }
            _ => {
                let t = self.value_tok(src, None);
                if t != d {
                    self.emit(MC_MOV, &d, &t, "z");
                }
            }
        }
    }

    fn raw_unary(&mut self, dt: &str, s: &str) -> bool {
        let code = match s.chars().next() {
            Some('-') => MC_NEG,
            Some('!') => MC_LNOT,
            Some('~') => MC_BNOT,
            _ => return false,
        };
        let r = s[1..].trim();
        if r.is_empty()
            || !r
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return false;
        }
        if code == MC_NEG
            && (r.starts_with("0x") || r.starts_with("0X") || r.parse::<i64>().is_ok())
        {
            return false;
        }
        let st = self.simple_tok(r, None);
        self.emit(code, dt, &st, "z");
        true
    }

    fn raw(&mut self, text: &str) {
        let t = text.trim().trim_end_matches(';').trim();
        if let Some((d, s)) = t.split_once('=') {
            if s.starts_with('=') || d.trim().contains("==") {
                self.emit(MC_NOP, "z", "z", "z");
                return;
            }
            let dt = self.simple_tok(d, None);
            let s = s.trim();
            if self.raw_unary(&dt, s) {
                return;
            }
            for (sym, code) in [
                ("<<", MC_SHL),
                (">>", MC_SHR),
                ("+", MC_ADD),
                ("-", MC_SUB),
                ("*", MC_MUL),
                ("/", MC_SDIV),
                ("%", MC_SMOD),
                ("&", MC_AND),
                ("|", MC_OR),
                ("^", MC_XOR),
            ] {
                if let Some((a, b)) = s.split_once(sym) {
                    let lt = self.simple_tok(a, None);
                    let rt = self.simple_tok(b, None);
                    self.emit(code, &dt, &lt, &rt);
                    return;
                }
            }
            let st = self.simple_tok(s, None);
            if dt != st {
                self.emit(MC_MOV, &dt, &st, "z");
            }
            return;
        }
        self.emit(MC_NOP, "z", "z", "z");
    }

    fn stmt(&mut self, s: &crate::ir::IrStmt) {
        use crate::ir::IrStmt::*;
        match s {
            Label(_) | Nop => {}
            Raw(t) => self.raw(t),
            Assign { dst, src } | Store { dst, src } => self.assign(dst, src),
            Phi { dst, args } => {
                let d = self.dst_tok(dst);
                let t = match args.first() {
                    Some(a) => self.value_tok(a, None),
                    None => "z".to_string(),
                };
                if t != d {
                    self.emit(MC_MOV, &d, &t, "z");
                }
            }
            Call { target, args, ret } => {
                for (i, a) in args.iter().enumerate() {
                    let at = self.value_tok(a, None);
                    let ar = format!("r{}.8", 300 + i);
                    self.emit(MC_MOV, &ar, &at, "z");
                }
                let tt = self.value_tok(target, None);
                let dd = match ret {
                    Some(r) => self.dst_tok(r),
                    None => "z".to_string(),
                };
                let code = if mc_direct_call_target(target) {
                    MC_CALL
                } else {
                    MC_ICALL
                };
                self.emit(code, &dd, &tt, "z");
            }
            Branch { cond, target } => {
                let mt = self.branch_target(target);
                match cond {
                    None => {
                        self.emit(MC_GOTO, "z", &mt, "z");
                        self.cur_terminates = true;
                    }
                    Some(text) => {
                        let comps: [(bool, &str, u32); 6] = [
                            (false, "==", MC_SETZ),
                            (false, "!=", MC_SETNZ),
                            (false, "<=", MC_SETLE),
                            (false, ">=", MC_SETGE),
                            (false, "<", MC_SETL),
                            (false, ">", MC_SETG),
                        ];
                        let mut done = false;
                        for (_, txt, code) in comps {
                            if let Some(idx) = text.find(txt) {
                                let lt = self.simple_tok(&text[..idx], None);
                                let rt = self.simple_tok(&text[idx + txt.len()..], None);
                                let tmp = self.tmp_tok(1);
                                self.emit(code, &tmp, &lt, &rt);
                                self.emit(MC_JCND, &mt, &tmp, "z");
                                done = true;
                                break;
                            }
                        }
                        if !done {
                            let t = self.simple_tok(text, None);
                            self.emit(MC_JCND, &mt, &t, "z");
                        }
                    }
                }
            }
            Switch {
                scrutinee,
                cases,
                default,
            } => {
                let st = self.simple_tok(scrutinee, None);
                for (value, target) in cases {
                    let mt = self.branch_target(target);
                    let tmp = self.tmp_tok(1);
                    let vt = Self::imm_tok(*value);
                    self.emit(MC_SETZ, &tmp, &st, &vt);
                    self.emit(MC_JCND, &mt, &tmp, "z");
                }
                match default {
                    Some(target) => {
                        let mt = self.branch_target(target);
                        self.emit(MC_GOTO, "z", &mt, "z");
                        self.cur_terminates = true;
                    }
                    None if cases.is_empty() => self.emit(MC_NOP, "z", "z", "z"),
                    None => {}
                }
            }
            Return(v) => {
                let t = match v {
                    Some(x) => self.value_tok(x, None),
                    None => "z".to_string(),
                };
                self.emit(MC_RET, "z", &t, "z");
                self.cur_terminates = true;
            }
        }
    }
}

/// One wire block: the statements of one `BLOCK` line, in order.
struct McWireBlock<'a> {
    ea: u64,
    stmts: Vec<&'a crate::ir::IrStmt>,
}

/// Split `ir` into wire blocks (see the wire-block rules documented
/// above `McEnc`) and collect branch-target resolutions: `IrBlock`
/// names and `Label` names mapped, first definition wins, to the ea
/// and serial of the wire block they open.
fn mc_wire_blocks<'a>(
    ir: &'a crate::ir::IrFunction,
    func_addr: u64,
) -> (
    Vec<McWireBlock<'a>>,
    std::collections::HashMap<String, u64>,
    std::collections::HashMap<String, usize>,
) {
    use crate::ir::IrStmt;
    let mut wire: Vec<McWireBlock<'a>> = Vec::new();
    let mut targets: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut block_serials: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for blk in &ir.blocks {
        let ea = blk.addr.unwrap_or(func_addr);
        let serial = wire.len();
        wire.push(McWireBlock {
            ea,
            stmts: Vec::new(),
        });
        targets.entry(blk.name.clone()).or_insert(ea);
        block_serials.entry(blk.name.clone()).or_insert(serial);
        let mut after_terminator = false;
        for st in &blk.stmts {
            if after_terminator {
                wire.push(McWireBlock {
                    ea,
                    stmts: Vec::new(),
                });
                after_terminator = false;
            }
            if let IrStmt::Label(name) = st {
                let split = wire.last().is_some_and(|w| {
                    !w.stmts.is_empty() && w.stmts.iter().any(|s| !matches!(s, IrStmt::Label(_)))
                });
                if split {
                    wire.push(McWireBlock {
                        ea,
                        stmts: Vec::new(),
                    });
                }
                targets.entry(name.clone()).or_insert(ea);
                block_serials.entry(name.clone()).or_insert(wire.len() - 1);
            }
            if let Some(w) = wire.last_mut() {
                w.stmts.push(st);
            }
            if st.is_terminator() {
                after_terminator = true;
            }
        }
    }
    (wire, targets, block_serials)
}

fn mc_edge_list(serials: &[usize]) -> String {
    if serials.is_empty() {
        return "-".to_string();
    }
    serials
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Encode an already-lifted IR function as microcode wire text (see
/// the grammar/mapping documented above `McEnc`). Blocks with no
/// lowered insns still emit their `BLOCK` line. `syms` maps symbol
/// names to addresses for `mop_v` operands, as built by
/// [`encode_microcode`].
pub fn encode_microcode_ir(
    ir: &crate::ir::IrFunction,
    func_addr: u64,
    syms: &std::collections::HashMap<String, u64>,
) -> String {
    let (wire, targets, block_serials) = mc_wire_blocks(ir, func_addr);
    let mut enc = McEnc {
        syms: syms.clone(),
        blocks: targets,
        block_serials,
        assigned: std::collections::HashMap::new(),
        next_reg: 100,
        next_tmp: 200,
        cur: Vec::new(),
        cur_succ: Vec::new(),
        cur_terminates: false,
        block_ea: func_addr,
        func_ea: func_addr,
        budget: 8192,
    };
    let mut out = String::new();
    if wire.is_empty() {
        out.push_str(&format!("BLOCK 0 {:x}\n", func_addr));
        return out;
    }
    let mut bodies: Vec<(u64, Vec<String>)> = Vec::with_capacity(wire.len());
    let mut succs: Vec<Vec<usize>> = Vec::with_capacity(wire.len());
    for (serial, blk) in wire.iter().enumerate() {
        enc.block_ea = blk.ea;
        enc.cur.clear();
        enc.cur_succ.clear();
        enc.cur_terminates = false;
        for st in &blk.stmts {
            enc.stmt(st);
        }
        let mut s = enc.cur_succ.clone();
        if !enc.cur_terminates && serial + 1 < wire.len() {
            s.push(serial + 1);
        }
        s.sort_unstable();
        s.dedup();
        s.truncate(MC_MAX_EDGES);
        bodies.push((enc.block_ea, enc.cur.clone()));
        succs.push(s);
    }
    let mut preds = vec![Vec::<usize>::new(); wire.len()];
    for (src, dsts) in succs.iter().enumerate() {
        for &dst in dsts {
            preds[dst].push(src);
        }
    }
    for list in preds.iter_mut() {
        list.sort_unstable();
        list.dedup();
        list.truncate(MC_MAX_EDGES);
    }
    for serial in 0..wire.len() {
        let (ea, insns) = &bodies[serial];
        if wire.len() > 1 {
            out.push_str(&format!(
                "BLOCK {} {:x} P{} S{}\n",
                serial,
                ea,
                mc_edge_list(&preds[serial]),
                mc_edge_list(&succs[serial])
            ));
        } else {
            out.push_str(&format!("BLOCK {} {:x}\n", serial, ea));
        }
        for l in insns {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// Encode one function's IR as microcode wire text (see the
/// grammar/mapping documented above `McEnc`). Blocks with no
/// lowered insns still emit their `BLOCK` line.
/// Database-wide name -> address map for microcode encoding.
fn sym_map(db: &Database) -> std::collections::HashMap<String, u64> {
    let mut syms: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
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

fn encode_microcode_with_syms(
    db: &Database,
    func: &crate::model::Function,
    syms: &std::collections::HashMap<String, u64>,
) -> String {
    let ir = crate::decompilers::decompile_ir(db, func);
    encode_microcode_ir(&ir, func.addr, syms)
}

pub fn encode_microcode(db: &Database, func: &crate::model::Function) -> String {
    encode_microcode_with_syms(db, func, &sym_map(db))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginDecision {
    Keep,
    Unload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookOutcome {
    Continue,
    Modified,
    Skip,
}

/// The IDA `plugin_t` lifecycle, as a trait.
pub trait IdaPlugin: Send + Sync {
    fn wanted_name(&self) -> &str;
    fn version(&self) -> &str {
        "1.0"
    }
    fn flags(&self) -> u32 {
        0
    }
    fn init(&mut self, _ctx: &PluginContext) -> PluginDecision {
        PluginDecision::Keep
    }
    fn run(&mut self, _log: &mut dyn FnMut(String)) {}
    /// Drain log lines emitted during init (Wine shim plugins).
    fn take_logs(&mut self) -> Vec<String> {
        Vec::new()
    }
    fn term(&mut self) {}
}

/// The Hex-Rays plugin shape: `agree()` decides whether the plugin
/// applies to this database at all, then the decompile hook sees each
/// function's lines after the backend produced them.
pub trait HexRaysPlugin: IdaPlugin {
    fn agree(&self, _ctx: &PluginContext) -> bool {
        true
    }
    fn decompile_hook(&self, _func_name: &str, _lines: &mut Vec<PseudoLine>) -> HookOutcome {
        HookOutcome::Continue
    }
}

enum Loaded {
    Rust(Box<dyn HexRaysPlugin>),
    Native(Box<native::NativePlugin>),
    Wine(Box<wine::WinePlugin>),
}

struct Record {
    name: String,
    version: String,
    kind: &'static str,
    enabled: bool,
    loaded: Option<Loaded>,
}

/// One `*.dcplugin` manifest found by [`PluginHost::list_manifests`],
/// without loading the plugin it describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginManifestInfo {
    pub manifest: PathBuf,
    pub name: String,
    pub version: String,
    pub entry: String,
    pub entry_exists: bool,
}

pub struct PluginHost {
    records: Vec<Record>,
    pub log: Vec<String>,
}

impl Default for PluginHost {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginHost {
    pub fn new() -> Self {
        let mut host = Self {
            records: Vec::new(),
            log: Vec::new(),
        };
        for plugin in builtins::builtin_plugins() {
            host.register_rust(plugin);
        }
        host
    }

    pub fn register_rust(&mut self, plugin: Box<dyn HexRaysPlugin>) {
        let name = plugin.wanted_name().to_string();
        let version = plugin.version().to_string();
        self.records.push(Record {
            name,
            version,
            kind: "rust",
            enabled: true,
            loaded: Some(Loaded::Rust(plugin)),
        });
    }

    pub fn load_native(&mut self, path: &std::path::Path) -> Result<String, String> {
        let plugin = native::NativePlugin::load(path)?;
        let name = plugin.name.clone();
        let version = plugin.version.clone();
        self.records.push(Record {
            name: name.clone(),
            version,
            kind: "native",
            enabled: true,
            loaded: Some(Loaded::Native(Box::new(plugin))),
        });
        Ok(name)
    }

    /// Load a native Windows IDA plugin DLL through the Wine shim
    /// (`tools/wine-ida-shim`, mirroring HexCraft's X-Tension bridge).
    pub fn load_wine(&mut self, path: &std::path::Path) -> Result<String, String> {
        let plugin = wine::WinePlugin::load(path)?;
        let name = plugin.wanted_name().to_string();
        let version = plugin.version().to_string();
        self.records.push(Record {
            name: name.clone(),
            version,
            kind: "wine",
            enabled: true,
            loaded: Some(Loaded::Wine(Box::new(plugin))),
        });
        Ok(name)
    }

    /// Load `*.dcplugin` manifests from a directory (best effort).
    pub fn load_manifests(&mut self, dir: &std::path::Path) -> Vec<String> {
        let mut msgs = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return msgs;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if path.extension().is_none_or(|e| e != "dcplugin") {
                continue;
            }
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    let manifest = parse_manifest(&text);
                    let name = manifest
                        .get("name")
                        .cloned()
                        .unwrap_or_else(|| "unnamed".to_string());
                    let enabled = manifest.get("enabled").is_none_or(|v| v != "false");
                    match manifest.get("kind").map(|s| s.as_str()) {
                        Some("native") => {
                            if let Some(entry) = manifest.get("entry") {
                                let full = dir.join(entry);
                                match self.load_native(&full) {
                                    Ok(loaded_name) => {
                                        self.set_enabled(&loaded_name, enabled);
                                        msgs.push(format!(
                                            "[Plugin] loaded {loaded_name} from {}",
                                            path.display()
                                        ));
                                    }
                                    Err(e) => {
                                        msgs.push(format!("[Plugin] {}: {e}", path.display()))
                                    }
                                }
                            }
                        }
                        _ => {
                            // Builtin kind: just note it (already registered).
                            self.set_enabled(&name, enabled);
                            msgs.push(format!("[Plugin] manifest {name} ({})", path.display()));
                        }
                    }
                }
                Err(e) => msgs.push(format!("[Plugin] {}: {e}", path.display())),
            }
        }
        msgs
    }

    /// List `*.dcplugin` manifests in `dir` (sorted by path), without
    /// loading them. A missing/unreadable directory yields no entries;
    /// unreadable or non-`.dcplugin` files are skipped.
    pub fn list_manifests(dir: &std::path::Path) -> Vec<PluginManifestInfo> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        let mut out = Vec::new();
        for path in paths {
            if path.extension().is_none_or(|e| e != "dcplugin") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let manifest = parse_manifest(&text);
            let entry = manifest.get("entry").cloned().unwrap_or_default();
            let entry_exists = !entry.is_empty() && dir.join(&entry).exists();
            out.push(PluginManifestInfo {
                manifest: path,
                name: manifest
                    .get("name")
                    .cloned()
                    .unwrap_or_else(|| "unnamed".to_string()),
                version: manifest.get("version").cloned().unwrap_or_default(),
                entry,
                entry_exists,
            });
        }
        out
    }

    pub fn set_enabled(&mut self, name: &str, enabled: bool) {
        for r in &mut self.records {
            if r.name == name {
                r.enabled = enabled;
            }
        }
    }

    pub fn names(&self) -> Vec<(String, String, &'static str, bool)> {
        self.records
            .iter()
            .map(|r| (r.name.clone(), r.version.clone(), r.kind, r.enabled))
            .collect()
    }

    pub fn init_all(&mut self, ctx: &PluginContext) -> Vec<String> {
        let mut msgs = Vec::new();
        for r in &mut self.records {
            if !r.enabled {
                continue;
            }
            let decision = match &mut r.loaded {
                Some(Loaded::Rust(p)) => p.init(ctx),
                Some(Loaded::Native(p)) => p.init(ctx),
                Some(Loaded::Wine(p)) => p.init(ctx),
                None => PluginDecision::Keep,
            };
            let drained_logs: Vec<String> = match &mut r.loaded {
                Some(Loaded::Rust(p)) => p.take_logs(),
                Some(Loaded::Native(p)) => p.take_logs(),
                Some(Loaded::Wine(p)) => p.take_logs(),
                None => Vec::new(),
            };
            msgs.extend(drained_logs);
            match decision {
                PluginDecision::Unload => {
                    msgs.push(format!("[Plugin] {} unloaded itself at init", r.name));
                    r.loaded = None;
                    r.enabled = false;
                }
                PluginDecision::Keep => {}
            }
        }
        msgs
    }

    pub fn agree_all(&self, ctx: &PluginContext) -> Vec<(String, bool)> {
        self.records
            .iter()
            .filter(|r| r.enabled)
            .filter_map(|r| match &r.loaded {
                Some(Loaded::Rust(p)) => Some((r.name.clone(), p.agree(ctx))),
                Some(Loaded::Native(p)) => Some((r.name.clone(), p.agree(ctx))),
                Some(Loaded::Wine(p)) => Some((r.name.clone(), p.agree(ctx))),
                None => None,
            })
            .collect()
    }

    pub fn run_plugin(&mut self, name: &str) -> Vec<String> {
        let mut lines = Vec::new();
        let mut sink = |s: String| lines.push(s);
        for r in &mut self.records {
            if r.name != name || !r.enabled {
                continue;
            }
            match &mut r.loaded {
                Some(Loaded::Rust(p)) => p.run(&mut sink),
                Some(Loaded::Native(p)) => p.run(&mut sink),
                Some(Loaded::Wine(p)) => p.run(&mut sink),
                None => {}
            }
        }
        lines
    }

    /// Run enabled, agreeing plugins' decompile hooks over `lines`.
    pub fn run_hooks(
        &self,
        ctx: &PluginContext,
        func_name: &str,
        lines: &mut Vec<PseudoLine>,
    ) -> Vec<String> {
        let mut msgs = Vec::new();
        for r in &self.records {
            if !r.enabled {
                continue;
            }
            let Some(loaded) = &r.loaded else { continue };
            let agrees = match loaded {
                Loaded::Rust(p) => p.agree(ctx),
                Loaded::Native(p) => p.agree(ctx),
                Loaded::Wine(p) => p.agree(ctx),
            };
            if !agrees {
                continue;
            }
            let outcome = match loaded {
                Loaded::Rust(p) => p.decompile_hook(func_name, lines),
                Loaded::Native(p) => p.decompile_hook(func_name, lines),
                Loaded::Wine(p) => p.decompile_hook(func_name, lines),
            };
            match outcome {
                HookOutcome::Modified => {
                    msgs.push(format!("[Plugin] {} rewrote {func_name}", r.name))
                }
                HookOutcome::Skip => msgs.push(format!("[Plugin] {} skipped {func_name}", r.name)),
                HookOutcome::Continue => {}
            }
        }
        msgs
    }

    /// Drain pending renames/comments recorded by enabled Wine plugins
    /// (via shim `api set_name` / `api set_cmt`) since the last drain.
    fn drain_wine_patches(&self) -> Vec<(u64, Vec<u8>)> {
        let mut patches = Vec::new();
        for r in &self.records {
            if !r.enabled {
                continue;
            }
            if let Some(Loaded::Wine(p)) = &r.loaded {
                patches.extend(p.take_patches());
            }
        }
        patches
    }

    fn drain_wine_pending(&self) -> (Vec<(u64, String)>, Vec<(u64, String)>) {
        let mut renames = Vec::new();
        let mut comments = Vec::new();
        for r in &self.records {
            if !r.enabled {
                continue;
            }
            if let Some(Loaded::Wine(p)) = &r.loaded {
                renames.extend(p.take_renames());
                comments.extend(p.take_comments());
            }
        }
        (renames, comments)
    }
}

/// Load `*.dcplugin` manifests from one directory via
/// [`PluginHost::load_manifests`] (native entries loaded, others noted).
pub fn load_manifest_dir(host: &mut PluginHost, dir: &std::path::Path) -> Vec<String> {
    host.load_manifests(dir)
}

/// Load manifests from the default plugin directories, in order:
/// `$DC_PLUGIN_PATH` (path-list), `<cwd>/plugins`, and
/// `<exe-dir>/plugins`. Only existing directories are scanned.
pub fn load_default_manifest_dirs(host: &mut PluginHost) -> Vec<String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(value) = std::env::var_os("DC_PLUGIN_PATH") {
        dirs.extend(std::env::split_paths(&value));
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("plugins"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        dirs.push(exe_dir.join("plugins"));
    }
    let mut msgs = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if !dir.is_dir() || seen.contains(&dir) {
            continue;
        }
        seen.push(dir.clone());
        msgs.extend(load_manifest_dir(host, &dir));
    }
    msgs
}

pub fn parse_manifest(text: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

/// Re-decompile every function with `backend_id`, then run plugin hooks.
pub fn redecompile_with_plugins(
    host: &PluginHost,
    db: &mut Database,
    backend_id: &str,
) -> Vec<String> {
    let ctx = PluginContext::from_db(db);
    let backend = crate::decompilers::by_id(backend_id);
    let mut msgs = Vec::new();
    for i in 0..db.functions.len() {
        let func = db.functions[i].clone();
        let mut lines = backend.decompile(db, &func);
        crate::decompiler::adopt_recovered_prototype(db, &func, &mut lines);
        msgs.extend(host.run_hooks(&ctx, &func.name, &mut lines));
        let (renames, comments) = host.drain_wine_pending();
        for (ea, new_name) in &renames {
            if let Some(func) = db.functions.iter_mut().find(|f| f.addr == *ea) {
                let old_name = std::mem::replace(&mut func.name, new_name.clone());
                msgs.push(format!(
                    "[Plugin] applied rename {old_name} -> {new_name} at {ea:X}"
                ));
            }
        }
        for (ea, text) in &comments {
            let mut applied = false;
            for func in &mut db.functions {
                if let Some(ins) = func.instructions.iter_mut().find(|ins| ins.addr == *ea) {
                    ins.comment = Some(text.clone());
                    applied = true;
                    break;
                }
            }
            if applied {
                msgs.push(format!("[Plugin] applied comment at {ea:X}"));
            }
        }
        for (ea, bytes) in host.drain_wine_patches() {
            let mut applied = false;
            for seg in &mut db.segments {
                if seg.contains(ea) {
                    let off = (ea - seg.addr) as usize;
                    if off + bytes.len() <= seg.data.len() {
                        seg.data[off..off + bytes.len()].copy_from_slice(&bytes);
                        applied = true;
                    }
                    break;
                }
            }
            if applied {
                msgs.push(format!(
                    "[Plugin] applied patch at {ea:X} ({} bytes)",
                    bytes.len()
                ));
            }
        }
        let keep_proto = db.recovered_prototypes.contains_key(&func.addr)
            && func.prototype.trim() == db.recovered_prototypes[&func.addr].trim();
        if let Some(first) = lines.first()
            && !keep_proto
        {
            db.functions[i].prototype = first.text.clone();
        }
        crate::decompiler::inject_inlined_comments(db, &func, &mut lines);
        db.functions[i].pseudo = lines;
    }
    msgs
}
