use crate::ir::{IrExpr, IrStmt, IrType, IrValue};
use crate::isa::x86_64::canonical_reg;
use crate::model::{Instruction, PseudoLine};

use super::Pending;
use super::parse::{
    is_assign_lhs_ident, is_reg_token, normalize_mnemonic, parse_assign_line, reg_width, slot_key,
    split_operands, strip_leading_cast,
};
use super::x86::Lifter;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FpRule {
    All(IrType),
    DestOnly(IrType),
    Convert { dst: IrType, src: IrType },
    FpToInt(IrType),
    SourceOnly(IrType),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum X86FpKind {
    Move,
    Binary(&'static str),
    Unary(&'static str),
    Call2(&'static str),
    Cast(IrType),
    CastInt,
    Compare,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct X86FpSpec {
    rule: FpRule,
    kind: X86FpKind,
}

fn x86_fp_spec(mnemonic: &str) -> Option<X86FpSpec> {
    let m = mnemonic.trim().to_ascii_lowercase();
    let m = m.strip_prefix('v').unwrap_or(m.as_str());
    let f32 = |kind| {
        Some(X86FpSpec {
            rule: FpRule::All(IrType::F32),
            kind,
        })
    };
    let f64s = |kind| {
        Some(X86FpSpec {
            rule: FpRule::All(IrType::F64),
            kind,
        })
    };
    match m {
        "movss" => f32(X86FpKind::Move),
        "movsd" => f64s(X86FpKind::Move),
        "addss" => f32(X86FpKind::Binary("+")),
        "addsd" => f64s(X86FpKind::Binary("+")),
        "subss" => f32(X86FpKind::Binary("-")),
        "subsd" => f64s(X86FpKind::Binary("-")),
        "mulss" => f32(X86FpKind::Binary("*")),
        "mulsd" => f64s(X86FpKind::Binary("*")),
        "divss" => f32(X86FpKind::Binary("/")),
        "divsd" => f64s(X86FpKind::Binary("/")),
        "maxss" => f32(X86FpKind::Call2("max")),
        "maxsd" => f64s(X86FpKind::Call2("max")),
        "minss" => f32(X86FpKind::Call2("min")),
        "minsd" => f64s(X86FpKind::Call2("min")),
        "sqrtss" => f32(X86FpKind::Unary("sqrt")),
        "sqrtsd" => f64s(X86FpKind::Unary("sqrt")),
        "comiss" | "ucomiss" => Some(X86FpSpec {
            rule: FpRule::All(IrType::F32),
            kind: X86FpKind::Compare,
        }),
        "comisd" | "ucomisd" => Some(X86FpSpec {
            rule: FpRule::All(IrType::F64),
            kind: X86FpKind::Compare,
        }),
        "cvtsi2ss" | "cvtsi2ssq" => Some(X86FpSpec {
            rule: FpRule::DestOnly(IrType::F32),
            kind: X86FpKind::Cast(IrType::F32),
        }),
        "cvtsi2sd" | "cvtsi2sdq" => Some(X86FpSpec {
            rule: FpRule::DestOnly(IrType::F64),
            kind: X86FpKind::Cast(IrType::F64),
        }),
        "cvtss2sd" => Some(X86FpSpec {
            rule: FpRule::Convert {
                dst: IrType::F64,
                src: IrType::F32,
            },
            kind: X86FpKind::Cast(IrType::F64),
        }),
        "cvtsd2ss" => Some(X86FpSpec {
            rule: FpRule::Convert {
                dst: IrType::F32,
                src: IrType::F64,
            },
            kind: X86FpKind::Cast(IrType::F32),
        }),
        "cvttss2si" | "cvttss2siq" | "cvtss2si" | "cvtss2siq" => Some(X86FpSpec {
            rule: FpRule::FpToInt(IrType::F32),
            kind: X86FpKind::CastInt,
        }),
        "cvttsd2si" | "cvttsd2siq" | "cvtsd2si" | "cvtsd2siq" => Some(X86FpSpec {
            rule: FpRule::FpToInt(IrType::F64),
            kind: X86FpKind::CastInt,
        }),
        _ => None,
    }
}

pub(super) fn aarch64_fp_reg_ty(op: &str) -> Option<IrType> {
    let t = op.trim().trim_start_matches('%');
    let rest = t.strip_prefix('s').or_else(|| t.strip_prefix('d'))?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if t.starts_with('s') {
        Some(IrType::F32)
    } else {
        Some(IrType::F64)
    }
}

fn riscv_fp_suffix_ty(s: &str) -> Option<IrType> {
    match s {
        "s" => Some(IrType::F32),
        "d" => Some(IrType::F64),
        _ => None,
    }
}

fn riscv_fp_rule(mnemonic: &str, ops: &[String]) -> Option<FpRule> {
    let m = mnemonic.trim().to_ascii_lowercase();
    match m.as_str() {
        "flw" => return Some(FpRule::DestOnly(IrType::F32)),
        "fld" => return Some(FpRule::DestOnly(IrType::F64)),
        "fsw" => return Some(FpRule::SourceOnly(IrType::F32)),
        "fsd" => return Some(FpRule::SourceOnly(IrType::F64)),
        "fmv.x.w" => return Some(FpRule::FpToInt(IrType::F32)),
        "fmv.x.d" => return Some(FpRule::FpToInt(IrType::F64)),
        "fmv.w.x" => return Some(FpRule::DestOnly(IrType::F32)),
        "fmv.d.x" => return Some(FpRule::DestOnly(IrType::F64)),
        "fmv.s" => return Some(FpRule::All(IrType::F32)),
        "fmv.d" => return Some(FpRule::All(IrType::F64)),
        _ => {}
    }
    let (base, rest) = m.split_once('.')?;
    match base {
        "feq" | "flt" | "fle" | "fgt" | "fge" | "fclass" => {
            riscv_fp_suffix_ty(rest).map(FpRule::FpToInt)
        }
        "fadd" | "fsub" | "fmul" | "fdiv" | "fsqrt" | "fmin" | "fmax" | "fsgnj" | "fsgnjn"
        | "fsgnjx" | "fmadd" | "fmsub" | "fnmsub" | "fnmadd" => {
            riscv_fp_suffix_ty(rest).map(FpRule::All)
        }
        "fcvt" => {
            let (dst, src) = rest.split_once('.')?;
            match (riscv_fp_suffix_ty(dst), riscv_fp_suffix_ty(src)) {
                (Some(dst), Some(src)) => Some(FpRule::Convert { dst, src }),
                (Some(dst), None) => Some(FpRule::DestOnly(dst)),
                (None, Some(src)) => Some(FpRule::FpToInt(src)),
                (None, None) => None,
            }
        }
        _ => {
            let _ = ops;
            None
        }
    }
}

fn fp_rule_for_ins(ins: &Instruction) -> Option<FpRule> {
    let m = ins.mnemonic.trim().to_ascii_lowercase();
    if let Some(spec) = x86_fp_spec(&m) {
        return Some(spec.rule);
    }
    if let Some(rule) = riscv_fp_rule(&m, &split_operands(&ins.operands)) {
        return Some(rule);
    }
    let ops = split_operands(&ins.operands);
    let first_ty = ops.first().and_then(|o| aarch64_fp_reg_ty(o));
    let source_ty = ops.iter().skip(1).find_map(|o| aarch64_fp_reg_ty(o));
    match m.as_str() {
        "fadd" | "fsub" | "fmul" | "fdiv" | "fmax" | "fmin" | "fmaxnm" | "fminnm" | "fnmul"
        | "fabd" | "fabs" | "fneg" | "fsqrt" | "frintn" | "frintp" | "frintm" | "frintz"
        | "frinta" | "frintx" | "frinti" => match (first_ty, source_ty) {
            (Some(dst), Some(src)) if dst != src => Some(FpRule::Convert { dst, src }),
            (Some(dst), _) => Some(FpRule::All(dst)),
            (None, Some(src)) => Some(FpRule::FpToInt(src)),
            _ => None,
        },
        "fmov" => match (first_ty, source_ty) {
            (Some(dst), Some(src)) if dst != src => Some(FpRule::Convert { dst, src }),
            (Some(dst), Some(_)) => Some(FpRule::All(dst)),
            (Some(dst), None) => Some(FpRule::DestOnly(dst)),
            (None, Some(src)) => Some(FpRule::FpToInt(src)),
            _ => None,
        },
        "fcvt" => match (first_ty, source_ty) {
            (Some(dst), Some(src)) if dst != src => Some(FpRule::Convert { dst, src }),
            (Some(dst), Some(_)) => Some(FpRule::All(dst)),
            (Some(dst), None) => Some(FpRule::DestOnly(dst)),
            (None, Some(src)) => Some(FpRule::FpToInt(src)),
            _ => None,
        },
        "scvtf" | "ucvtf" => first_ty.map(FpRule::DestOnly),
        "fcvtzs" | "fcvtzu" | "fcvtas" | "fcvtau" | "fcvtms" | "fcvtmu" | "fcvtns" | "fcvtnu"
        | "fcvtps" | "fcvtpu" => source_ty.map(FpRule::FpToInt),
        "ldr" | "ldur" | "ldp" => first_ty.map(FpRule::DestOnly),
        "str" | "stur" | "stp" => first_ty.map(FpRule::SourceOnly),
        _ => None,
    }
}

pub(super) fn structured_fp_assign_for(ins: &Instruction, line: &str) -> Option<IrStmt> {
    let rule = fp_rule_for_ins(ins)?;
    let (lhs, rhs) = parse_assign_line(line)?;
    let rhs = strip_leading_cast(rhs);
    let dst = if is_assign_lhs_ident(lhs) {
        IrValue::Reg(lhs.to_string())
    } else {
        IrValue::Expr(lhs.to_string())
    };
    let expr_val = IrValue::Expr(rhs.to_string());
    let src = match rule {
        FpRule::All(ty) => IrValue::typed(ty, expr_val),
        FpRule::DestOnly(ty) => IrValue::Tree(Box::new(IrExpr::Cast {
            ty,
            expr: Box::new(IrExpr::Val(expr_val)),
        })),
        FpRule::Convert {
            dst: dst_ty,
            src: src_ty,
        } => IrValue::Tree(Box::new(IrExpr::Cast {
            ty: dst_ty,
            expr: Box::new(IrExpr::Val(IrValue::typed(src_ty, expr_val))),
        })),
        FpRule::FpToInt(src_ty) => IrValue::Tree(Box::new(IrExpr::Cast {
            ty: IrType::I32,
            expr: Box::new(IrExpr::Val(IrValue::typed(src_ty, expr_val))),
        })),
        FpRule::SourceOnly(ty) => IrValue::typed(ty, expr_val),
    };
    Some(IrStmt::Assign { dst, src })
}

impl<'a> Lifter<'a> {
    fn fp_dst_var(&mut self, op: &str, ins: &Instruction, width: usize) -> String {
        let t = op.trim();
        if let Some(key) = slot_key(t) {
            return self.slot_var(&key);
        }
        if is_reg_token(t) {
            let canon = canonical_reg(t);
            if canon == "rsp" || canon == "rbp" {
                return String::new();
            }
            let var = self.reg_var(&canon, width);
            self.reg_expr.insert(canon, var.clone());
            return var;
        }
        self.expr(op, ins, false)
    }

    fn fp_operand_text(&mut self, op: &str, ins: &Instruction) -> String {
        let t = op.trim();
        if let Some(rest) = t.strip_prefix('#').or_else(|| t.strip_prefix('$')) {
            return rest.trim().to_string();
        }
        self.expr(op, ins, false)
    }

    fn fp_width(ty: IrType) -> usize {
        match ty {
            IrType::F32 => 4,
            IrType::F64 => 8,
            _ => 4,
        }
    }

    /// Scalar SSE/AVX FP instruction: emit a typed assignment line
    /// (except comparisons, which become the pending condition and a
    /// typing hint for IR construction) and return `true`.
    pub(super) fn emit_scalar_fp(
        &mut self,
        ins: &Instruction,
        ops: &[String],
        indent: u8,
        out: &mut Vec<PseudoLine>,
    ) -> bool {
        let m_owned = normalize_mnemonic(ins.mnemonic.trim_start_matches("rep ").trim());
        let Some(spec) = x86_fp_spec(&m_owned) else {
            return false;
        };
        if ops.is_empty() {
            return false;
        }
        if matches!(spec.kind, X86FpKind::Compare) {
            if ops.len() < 2 {
                return false;
            }
            let left = self.fp_operand_text(&ops[0], ins);
            let right = self.fp_operand_text(&ops[1], ins);
            self.pending = Some(Pending {
                left: left.clone(),
                right: Some(right.clone()),
                nonzero: false,
            });
            self.fp_hints
                .push((ins.addr, format!("{} {}, {};", ins.mnemonic, left, right)));
            return true;
        }
        let dst_ty = match spec.rule {
            FpRule::All(ty) | FpRule::DestOnly(ty) => ty,
            FpRule::Convert { dst, .. } => dst,
            FpRule::FpToInt(_) | FpRule::SourceOnly(_) => IrType::I32,
        };
        let dst_width = match spec.kind {
            X86FpKind::CastInt => {
                let w = reg_width(&ops[0]);
                if w > 0 { w } else { 4 }
            }
            _ => Self::fp_width(dst_ty),
        };
        let lhs = self.fp_dst_var(&ops[0], ins, dst_width);
        let text = match spec.kind {
            X86FpKind::Move => {
                if ops.len() < 2 {
                    return false;
                }
                let src_op = ops.last().map(String::as_str).unwrap_or(&ops[1]);
                let rhs = self.fp_operand_text(src_op, ins);
                if lhs.is_empty() || lhs == rhs {
                    return true;
                }
                format!("{lhs} = {rhs};")
            }
            X86FpKind::Binary(sym) => {
                let (a, b) = if ops.len() >= 3 {
                    (
                        self.fp_operand_text(&ops[1], ins),
                        self.fp_operand_text(&ops[2], ins),
                    )
                } else if ops.len() == 2 {
                    (
                        self.fp_operand_text(&ops[0], ins),
                        self.fp_operand_text(&ops[1], ins),
                    )
                } else {
                    return false;
                };
                if lhs.is_empty() {
                    return true;
                }
                format!("{lhs} = ({a} {sym} {b});")
            }
            X86FpKind::Unary(name) => {
                let src_op = if ops.len() >= 2 { &ops[1] } else { &ops[0] };
                let a = self.fp_operand_text(src_op, ins);
                if lhs.is_empty() {
                    return true;
                }
                format!("{lhs} = {name}({a});")
            }
            X86FpKind::Call2(name) => {
                let (a, b) = if ops.len() >= 3 {
                    (
                        self.fp_operand_text(&ops[1], ins),
                        self.fp_operand_text(&ops[2], ins),
                    )
                } else if ops.len() == 2 {
                    (
                        self.fp_operand_text(&ops[0], ins),
                        self.fp_operand_text(&ops[1], ins),
                    )
                } else {
                    return false;
                };
                if lhs.is_empty() {
                    return true;
                }
                format!("{lhs} = {name}({a}, {b});")
            }
            X86FpKind::Cast(ty) => {
                if ops.len() < 2 {
                    return false;
                }
                let rhs = self.fp_operand_text(&ops[1], ins);
                if lhs.is_empty() {
                    return true;
                }
                format!("{lhs} = ({}){rhs};", ty.c_name())
            }
            X86FpKind::CastInt => {
                if ops.len() < 2 {
                    return false;
                }
                let rhs = self.fp_operand_text(&ops[1], ins);
                if lhs.is_empty() {
                    return true;
                }
                let int_name = if dst_width >= 8 { "__int64" } else { "int" };
                format!("{lhs} = ({int_name}){rhs};")
            }
            X86FpKind::Compare => unreachable!(),
        };
        out.push(PseudoLine::new(indent, text, Some(ins.addr)));
        self.pending = None;
        true
    }
}

fn riscv_fp_reg_name(name: &str) -> bool {
    let t = name.trim();
    if let Some(rest) = t.strip_prefix('f') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    for prefix in ["ft", "fs", "fa"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

pub(super) fn generic_fp_reg_name(isa: &str, name: &str) -> bool {
    if matches!(isa, "aarch64" | "aarch64be") {
        aarch64_fp_reg_ty(name).is_some()
    } else if isa.starts_with("rv") || isa.contains("riscv") {
        riscv_fp_reg_name(name)
    } else {
        false
    }
}

pub(super) fn riscv_fmt_ir(fmt: &str) -> Option<IrType> {
    match fmt {
        "s" => Some(IrType::F32),
        "d" => Some(IrType::F64),
        _ => None,
    }
}
