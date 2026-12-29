//! Best-effort VB5/VB6 p-code stack decompiler.
//!
//! Performs a simple stack-to-locals simulation over the instruction
//! stream the `vb_pcode` ISA sweep produced (`Instruction.mnemonic`
//! names from the sandsprite/ATRAPSLLC/DotFix-agreed tables, operands
//! as `0x…` hex or `loc_<target>` for branches), mirroring
//! `cil::decompile_cil` for .NET. Output is VB6-flavoured pseudocode
//! in the `frontends::vb6` style (`Function … End Function`, `Dim`-free
//! assignments, `GoTo`), one `PseudoLine` per statement.
//!
//! Known approximations (RESEARCH status, like `cil.rs`): call arity
//! is not recoverable from the operand, so arguments are left on the
//! stack; `Mem`/`ImpAd` stores assume the address sits below the
//! value; address loads (`…Rf…`, `…Ad`) render as plain variable
//! reads; loop constructs (`ForStep*`, `Next*`) stay comments - the
//! structured rendering of native bodies is `frontends::vb6`'s job.

use crate::decompiler::frontends::vb6::vb_prototype;
use crate::model::{Database, Function, PseudoLine};
use std::collections::HashSet;

#[derive(Clone, Debug)]
enum Val {
    Imm(String),
    Expr(String),
}

impl Val {
    fn text(&self) -> &str {
        match self {
            Val::Imm(s) | Val::Expr(s) => s,
        }
    }
}

fn push(stack: &mut Vec<Val>, v: Val) {
    if stack.len() < 256 {
        stack.push(v);
    }
}

fn pop(stack: &mut Vec<Val>) -> Val {
    stack
        .pop()
        .unwrap_or_else(|| Val::Expr("/*stack*/".to_string()))
}

fn binary(stack: &mut Vec<Val>, op: &str) {
    let b = pop(stack);
    let a = pop(stack);
    push(
        stack,
        Val::Expr(format!("({} {op} {})", a.text(), b.text())),
    );
}

fn parse_hex(s: &str) -> Option<u64> {
    let s = s.trim();
    let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

/// Rendered literal for a `Lit*` operand (hex digits from the sweep).
fn lit_value(mnemonic: &str, operands: &str) -> String {
    let op = operands.trim();
    if mnemonic == "LitVar_Missing" {
        return "Missing".to_string();
    }
    if mnemonic == "LitVar_TRUE" {
        return "True".to_string();
    }
    if mnemonic.contains("Str") {
        // String-table offset, not the text itself.
        return format!("str_{op}");
    }
    if mnemonic.contains("Date") {
        return format!("date_{op}");
    }
    let Some(v) = parse_hex(op) else {
        return op.to_string();
    };
    if mnemonic.contains("R4FP") {
        return format!("{}", f32::from_bits(v as u32));
    }
    if mnemonic.contains("R8") {
        return format!("{}", f64::from_bits(v));
    }
    // Sign-extend by operand width: 4 hex digits is an I2, 8 an I4.
    let digits = op.len().saturating_sub(2);
    let signed = if digits <= 4 {
        (v as u16) as i16 as i64
    } else if digits <= 8 {
        (v as u32) as i32 as i64
    } else {
        v as i64
    };
    signed.to_string()
}

/// Rendered variable/memory name for a load/store operand.
fn var_name(mnemonic: &str, operands: &str) -> String {
    let op = operands.trim();
    let base = match parse_hex(op) {
        Some(v) => v.to_string(),
        None => op.to_string(),
    };
    if mnemonic.contains("Mem") {
        format!("mem_{base}")
    } else if mnemonic.contains("ImpAd") {
        format!("imp_{base}")
    } else if mnemonic.contains("Ary") {
        format!("ary_{base}")
    } else {
        format!("var_{base}")
    }
}

fn binary_op(mnemonic: &str) -> Option<&'static str> {
    if mnemonic.contains("ImpAd") || mnemonic.contains("Call") {
        return None;
    }
    let m = mnemonic;
    if m.starts_with("Add") {
        Some("+")
    } else if m.starts_with("Sub") {
        Some("-")
    } else if m.starts_with("Mul") {
        Some("*")
    } else if m.starts_with("Div") {
        Some("/")
    } else if m.starts_with("Mod") {
        Some("Mod")
    } else if m.starts_with("Concat") {
        Some("&")
    } else if m.starts_with("Eqv") {
        Some("Eqv")
    } else if m.starts_with("Eq") {
        Some("=")
    } else if m.starts_with("Ne") {
        Some("<>")
    } else if m.starts_with("Lt") {
        Some("<")
    } else if m.starts_with("Gt") {
        Some(">")
    } else if m.starts_with("Le") {
        Some("<=")
    } else if m.starts_with("Ge") {
        Some(">=")
    } else if m.starts_with("And") {
        Some("And")
    } else if m.starts_with("Or") {
        Some("Or")
    } else if m.starts_with("Xor") {
        Some("Xor")
    } else if m.starts_with("Imp") {
        Some("Imp")
    } else if m.starts_with("Like") {
        Some("Like")
    } else {
        None
    }
}

fn is_store(mnemonic: &str) -> bool {
    // Call forms carrying St (LateMemCallSt) are calls, handled first.
    !mnemonic.contains("Call") && mnemonic.contains("St")
}

fn is_load(mnemonic: &str) -> bool {
    !mnemonic.contains("Call") && mnemonic.contains("Ld")
}

pub fn decompile_pcode(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let _ = db;
    let mut out: Vec<PseudoLine> = Vec::new();
    let name = if func.name.is_empty() {
        "proc".to_string()
    } else {
        func.name.clone()
    };
    let proto = if func.prototype.is_empty() {
        format!("Variant Function {name}()")
    } else if func.prototype.contains(" Function ") {
        func.prototype.clone()
    } else {
        vb_prototype(&func.prototype, func)
    };
    out.push(PseudoLine::new(0, proto, Some(func.addr)));
    out.push(PseudoLine::new(0, "{", Some(func.addr)));

    if func.instructions.is_empty() {
        out.push(PseudoLine::new(
            1,
            "' no p-code body".to_string(),
            Some(func.addr),
        ));
        out.push(PseudoLine::new(0, "End Function", Some(func.end)));
        return out;
    }

    let targets: HashSet<u64> = func
        .instructions
        .iter()
        .filter_map(|ins| ins.target)
        .collect();

    let mut stack: Vec<Val> = Vec::new();
    for ins in &func.instructions {
        let m = ins.mnemonic.as_str();
        let at = Some(ins.addr);
        if targets.contains(&ins.addr) {
            out.push(PseudoLine::new(0, format!("loc_{:X}:", ins.addr), at));
        }
        let operands = ins.operands.trim();

        if m.starts_with("ExitProc") {
            if let Some(v) = stack.pop() {
                let v = v.text().to_string();
                if v != "/*stack*/" && !v.is_empty() {
                    out.push(PseudoLine::new(1, format!("{name} = {v}"), at));
                }
            }
            out.push(PseudoLine::new(1, "Exit Function", at));
            stack.clear();
        } else if m == "Branch" || m.starts_with("BranchT") || m.starts_with("BranchF") {
            let label = match ins.target {
                Some(t) => format!("loc_{t:X}"),
                None if !operands.is_empty() => operands.to_string(),
                None => "loc_0".to_string(),
            };
            if m == "Branch" {
                out.push(PseudoLine::new(1, format!("GoTo {label}"), at));
            } else if m.starts_with("BranchT") {
                let cond = pop(&mut stack);
                out.push(PseudoLine::new(
                    1,
                    format!("If {} Then GoTo {label}", cond.text()),
                    at,
                ));
            } else {
                let cond = pop(&mut stack);
                out.push(PseudoLine::new(
                    1,
                    format!("If Not {} Then GoTo {label}", cond.text()),
                    at,
                ));
            }
        } else if m.starts_with("Lit") {
            push(&mut stack, Val::Imm(lit_value(m, operands)));
        } else if m.contains("Call") {
            // Arity is not in the operand; leave the stack alone.
            let target = match parse_hex(operands) {
                Some(v) => format!("proc_{v}"),
                None if operands.is_empty() => "proc_unknown".to_string(),
                None => operands.to_string(),
            };
            out.push(PseudoLine::new(1, format!("Call {target}"), at));
        } else if m.contains("Ary1Ld") {
            let idx = pop(&mut stack);
            push(
                &mut stack,
                Val::Expr(format!("{}({})", var_name(m, operands), idx.text())),
            );
        } else if is_store(m) {
            let value = if m.contains("NoPop") {
                stack
                    .last()
                    .cloned()
                    .unwrap_or_else(|| Val::Expr("/*stack*/".to_string()))
            } else {
                pop(&mut stack)
            };
            if m.contains("Ary1St") && !m.contains("NoPop") {
                let idx = pop(&mut stack);
                out.push(PseudoLine::new(
                    1,
                    format!(
                        "{}({}) = {}",
                        var_name(m, operands),
                        idx.text(),
                        value.text()
                    ),
                    at,
                ));
            } else if (m.contains("MemSt") || m.contains("ImpAdSt")) && !m.contains("NoPop") {
                let addr = pop(&mut stack);
                out.push(PseudoLine::new(
                    1,
                    format!("{} = {}", addr.text(), value.text()),
                    at,
                ));
            } else {
                out.push(PseudoLine::new(
                    1,
                    format!("{} = {}", var_name(m, operands), value.text()),
                    at,
                ));
            }
        } else if m == "FLdZeroAd" {
            push(&mut stack, Val::Imm("0".to_string()));
        } else if is_load(m) {
            push(&mut stack, Val::Expr(var_name(m, operands)));
        } else if let Some(op) = binary_op(m) {
            binary(&mut stack, op);
        } else if m.starts_with("Not") {
            let v = pop(&mut stack);
            push(&mut stack, Val::Expr(format!("Not ({})", v.text())));
        } else if m.contains("Neg") {
            let v = pop(&mut stack);
            push(&mut stack, Val::Expr(format!("-({})", v.text())));
        } else if m.starts_with("Pop") {
            pop(&mut stack);
        } else if m == "OnErrorResumeNext" {
            out.push(PseudoLine::new(1, "On Error Resume Next", at));
        } else {
            let text = if operands.is_empty() {
                format!("' {m}")
            } else {
                format!("' {m} {operands}")
            };
            out.push(PseudoLine::new(1, text, at));
        }
    }

    out.push(PseudoLine::new(0, "End Function", Some(func.end)));
    out
}
