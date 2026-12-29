//! Cross-function prototype recovery from call sites (RetDec
//! `param_return` / Snowman `SignatureAnalyzer` idea, roadmap §10
//! ranks #1 and #2), across languages and calling conventions.
//!
//! Priority is `PRIORITY_DEBUG > PRIORITY_LTI/LibMatch > call-site
//! evidence`: a DWARF frame, STABS prototype, C header declaration or
//! named/typed `Function::prototype` is never replaced. Built-in
//! catalogue declarations ([`super::libmatch::builtin_prototype`]) are
//! applied to library/import/LibMatch-identified symbols first; remaining
//! eligible functions get a best-effort declaration from consistent
//! argument setup observed at direct call sites.
//!
//! Calling-convention evidence (chosen per callee from `.siglist`
//! `conv=`, MSVC name decoration, or [`conv_for_db`]):
//! - `ms64`: `rcx, rdx, r8, r9` + `xmm0..xmm3`, shadow space ignored.
//! - `sysv`/`sysv64`: `rdi, rsi, rdx, rcx, r8, r9` + `xmm0..xmm7`.
//! - `cdecl`: stack pushes / `[esp+4]`-style writes.
//! - `stdcall`: same stack evidence, plus callee `ret imm` confirmation.
//! - `fastcall`: `ecx, edx` + stack.
//! - `thiscall`: `ecx` (this) + stack.
//! - `pascal`/Delphi `register`: `eax, edx, ecx` + stack; lowest
//!   confidence, because the same three registers are often scratch.
//! - Non-x86 ISAs (ARM/AArch32 hard/soft-float, AArch64, MIPS
//!   o32/n32/n64, PPC32/64, RISC-V 32/64): argument and return
//!   registers come from [`crate::decompiler::abi::rules_for`], which
//!   also reads ELF `e_flags` for the ABI variant. Explicit signature
//!   conventions stay x86-specific; non-x86 binaries resolve to their
//!   ISA ABI table.
//!
//! Confidence rules: at least two consistent call sites with identical
//! argument counts and width-derived types; no gaps in the argument
//! sequence; conflicting counts/types, indirect calls and
//! language/convention mismatches are left generic (a mismatch raises
//! the bar to three agreeing call sites). Parameter types come only
//! from register width and zero/sign-extension evidence (`int`,
//! `unsigned int`, `__int64`, `unsigned __int64`, `float`, `double`);
//! no pointer, struct-by-value, varargs or Pascal-syntax inference is
//! attempted. `Function::prototype` stays C-like because all language
//! frontends parse C-like declarations; `lang`/`conv` travel in
//! `Database::recovered_signature_meta`.
//!
//! Return type is never fabricated: `int` is the neutral fallback,
//! and `void` is used only when all observed callers demonstrably
//! ignore `rax`/`eax` after the call — a low-confidence inference,
//! since C callers may discard a meaningful return value.

use std::collections::{HashMap, HashSet};

use crate::decompiler::abi::{self, AbiRules};
use crate::decompiler::options;
use crate::model::{Database, Function, InstrKind, Instruction};
use crate::signatures::libmatch::{SignatureConv, SignatureLang, lang_for_name, resolve_conv};

const MAX_OBSERVATIONS: usize = 32;
const MAX_LOOKBACK: usize = 24;
const MAX_PUSHES: usize = 8;
const MAX_RETURN_CHECK: usize = 4;
const MIN_CALL_SITES: usize = 2;
const MIN_CALL_SITES_DOWNGRADED: usize = 3;

const SYSV_GP: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const WIN64_GP: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
const SYSV_XMM: [&str; 8] = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
];
const WIN64_XMM: [&str; 4] = ["xmm0", "xmm1", "xmm2", "xmm3"];

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CallObs {
    types: Vec<String>,
    ignores_return: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Abi {
    SysV64,
    Ms64,
    Cdecl32,
    Stdcall32,
    Fastcall32,
    Thiscall32,
    Pascal32,
    Rules(&'static AbiRules),
}

/// Convention inferred from the binary's format, ISA and detected ABI
/// string (`Database::calling_convention`). Non-x86 ISAs stay
/// `Unknown` here; [`abi_for`] resolves their registers through
/// [`crate::decompiler::abi::rules_for`].
pub fn conv_for_db(db: &Database) -> SignatureConv {
    let cc = db.calling_convention.as_deref().unwrap_or("");
    let pe_like = matches!(db.format.as_str(), "pe" | "coff" | "ecoff" | "ne");
    if pe_like && matches!(db.isa.as_str(), "x86_64" | "i386") {
        if db.isa == "x86_64" || cc.contains("Microsoft x64") {
            return SignatureConv::Ms64;
        }
        if cc.contains("stdcall") {
            return SignatureConv::Stdcall;
        }
        if cc.contains("fastcall") && !cc.contains("cdecl") {
            return SignatureConv::Fastcall;
        }
        return SignatureConv::Cdecl;
    }
    match db.isa.as_str() {
        "x86_64" => SignatureConv::Sysv64,
        "i386" => {
            if cc.contains("stdcall") {
                SignatureConv::Stdcall
            } else {
                SignatureConv::Cdecl
            }
        }
        _ => SignatureConv::Unknown,
    }
}

/// Convention from MSVC name decoration, when unambiguous.
pub fn conv_for_name(name: &str) -> SignatureConv {
    if let Some(at) = name.rfind('@') {
        let suffix = &name[at + 1..];
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            return if name.starts_with('@') {
                SignatureConv::Fastcall
            } else {
                SignatureConv::Stdcall
            };
        }
    }
    if name.starts_with('?')
        && name.contains("@@")
        && name
            .split_once("@@")
            .is_some_and(|(_, tail)| tail.starts_with(['A', 'B', 'E', 'Q']))
    {
        return SignatureConv::Thiscall;
    }
    if name.starts_with("System.") || name.contains("TForm") {
        return SignatureConv::Pascal;
    }
    SignatureConv::Unknown
}

fn conv_for_callee(db: &Database, f: &Function) -> SignatureConv {
    if let Some((_, conv)) = db.recovered_signature_meta.get(&f.addr)
        && let Some(parsed) = SignatureConv::parse(conv)
        && parsed != SignatureConv::Unknown
    {
        return parsed;
    }
    let named = conv_for_name(&f.name);
    if named != SignatureConv::Unknown {
        return named;
    }
    conv_for_db(db)
}

fn abi_for(db: &Database, f: &Function) -> Option<Abi> {
    let conv = conv_for_callee(db, f);
    match db.isa.as_str() {
        "x86_64" => Some(match conv {
            SignatureConv::Ms64 => Abi::Ms64,
            _ => Abi::SysV64,
        }),
        "i386" => Some(match conv {
            SignatureConv::Stdcall => Abi::Stdcall32,
            SignatureConv::Fastcall => Abi::Fastcall32,
            SignatureConv::Thiscall => Abi::Thiscall32,
            SignatureConv::Pascal => Abi::Pascal32,
            _ => Abi::Cdecl32,
        }),
        _ => abi::rules_for(db).map(Abi::Rules),
    }
}

/// True when the prototype already has a debug/header-supplied
/// declaration that outranks LibMatch and call-site evidence.
pub fn is_authoritative_prototype(db: &Database, f: &Function) -> bool {
    if let Some(frame) = db.dwarf_frame.get(&f.addr)
        && !frame.params.is_empty()
    {
        return true;
    }
    if f.debug_locals.iter().any(|s| s.starts_with("[STABS] ")) {
        return true;
    }
    !is_generic_prototype(&f.prototype, &f.name)
}

/// True for an empty prototype, a bare name, or a lifter-generated
/// signature whose parameters are all `aN` placeholders and whose
/// return prefix is a generic integer/qualifier spelling.
pub fn is_generic_prototype(proto: &str, name: &str) -> bool {
    let p = proto.trim();
    if p.is_empty() || p == name {
        return true;
    }
    let Some(open) = p.rfind('(') else {
        return false;
    };
    let mut depth = 0i32;
    let mut close = None;
    for (i, ch) in p[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return false;
    };
    let inner = p[open + 1..close].trim();
    let args_generic = inner.is_empty()
        || inner.eq_ignore_ascii_case("void")
        || inner.split(',').all(|part| {
            let last = part
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_start_matches(['*', '&']);
            last.len() > 1 && last.starts_with('a') && last[1..].chars().all(|c| c.is_ascii_digit())
        });
    if !args_generic {
        return false;
    }
    let prefix = p[..open].trim();
    let before_name = prefix.strip_suffix(name).unwrap_or(prefix);
    before_name.split_whitespace().all(|w| {
        matches!(
            w.to_ascii_lowercase().as_str(),
            "int"
                | "void"
                | "__int64"
                | "__int32"
                | "__fastcall"
                | "__cdecl"
                | "__stdcall"
                | "__thiscall"
                | "__noreturn"
                | "static"
                | "const"
        )
    })
}

fn retype(db: &mut Database, idx: usize, proto: &str, lang: SignatureLang, conv: SignatureConv) {
    let addr = db.functions[idx].addr;
    db.functions[idx].prototype = proto.to_string();
    db.recovered_prototypes.insert(addr, proto.to_string());
    db.recovered_signature_meta
        .insert(addr, (lang.as_str().to_string(), conv.as_str().to_string()));
}

fn signature_conv(db: &Database, idx: usize) -> SignatureConv {
    let f = &db.functions[idx];
    if let Some((_, conv)) = db.recovered_signature_meta.get(&f.addr) {
        return SignatureConv::parse(conv).unwrap_or(SignatureConv::Unknown);
    }
    resolve_conv(db, f, SignatureConv::Unknown)
}

/// Recover prototypes for eligible functions. Returns load messages.
pub fn apply(db: &mut Database) -> Vec<String> {
    if db.format == "demo" || matches!(db.isa.as_str(), "jvm" | "cil") {
        return Vec::new();
    }
    // 1. LTI-style builtin catalogue, gated to library/imported/named
    //    symbols so a generic `sub_*` is never named by a guess.
    let mut builtin_count = 0usize;
    for idx in 0..db.functions.len() {
        let f = &db.functions[idx];
        if f.name.starts_with("sub_") && f.library.is_none() {
            continue;
        }
        if is_authoritative_prototype(db, f) || db.recovered_prototypes.contains_key(&f.addr) {
            continue;
        }
        if let Some((proto, _)) = crate::signatures::libmatch::builtin_prototype(&f.name) {
            let lang = lang_for_name(&f.name);
            let conv = signature_conv(db, idx);
            retype(db, idx, proto, lang, conv);
            builtin_count += 1;
        }
    }

    // 2. Call-site evidence for functions still lacking a prototype.
    let budget = options::current().max_instructions_per_function;
    let mut obs: HashMap<u64, Vec<CallObs>> = HashMap::new();
    for caller in &db.functions {
        for (i, ins) in caller.instructions.iter().enumerate() {
            if ins.kind != InstrKind::Call {
                continue;
            }
            let Some(target) = ins.target else { continue };
            let Some(ci) = db.function_index_exact(target) else {
                continue;
            };
            let Some(abi) = abi_for(db, &db.functions[ci]) else {
                continue;
            };
            let limit = if budget == 0 {
                MAX_LOOKBACK
            } else {
                MAX_LOOKBACK.min(budget)
            };
            let Some(o) = call_observation(abi, &caller.instructions, i, limit) else {
                continue;
            };
            let list = obs.entry(target).or_default();
            if list.len() < MAX_OBSERVATIONS {
                list.push(o);
            }
        }
    }

    let mut inferred = Vec::new();
    for idx in 0..db.functions.len() {
        let f = &db.functions[idx];
        if is_authoritative_prototype(db, f) || db.recovered_prototypes.contains_key(&f.addr) {
            continue;
        }
        let Some(list) = obs.get(&f.addr) else {
            continue;
        };
        // All call sites must agree; dedup first so repeated identical
        // evidence from the same callsite pattern is not a conflict.
        let unique: HashSet<&CallObs> = list.iter().collect();
        if unique.len() != 1 {
            continue;
        }
        let conv = conv_for_callee(db, f);
        let lang = lang_for_name(&f.name);
        let downgraded = conv_lang_mismatch(db, conv, lang)
            || (conv == SignatureConv::Stdcall && !stdcall_cleanup(&f.instructions));
        let need = if downgraded {
            MIN_CALL_SITES_DOWNGRADED
        } else {
            MIN_CALL_SITES
        };
        if list.len() < need {
            continue;
        }
        let first = &list[0];
        let ret = if list.len() >= need && list.iter().all(|o| o.ignores_return) {
            "void"
        } else {
            "int"
        };
        let params: Vec<String> = first
            .types
            .iter()
            .enumerate()
            .map(|(n, ty)| format!("{ty} arg{}", n + 1))
            .collect();
        let proto = format!("{ret} {}({})", f.name, params.join(", "));
        inferred.push((idx, proto, lang, conv));
    }
    let inferred_count = inferred.len();
    for (idx, proto, lang, conv) in inferred {
        retype(db, idx, &proto, lang, conv);
    }

    let mut msgs = Vec::new();
    if builtin_count > 0 || inferred_count > 0 {
        msgs.push(format!(
            "[PROTOTYPE] {builtin_count} catalogue prototype(s), {inferred_count} call-site prototype(s)"
        ));
    }
    msgs
}

/// A signature's language/convention that disagrees with the binary's
/// detected context lowers the evidence bar rather than fabricating.
fn conv_family(conv: SignatureConv) -> Option<&'static str> {
    match conv {
        SignatureConv::Sysv | SignatureConv::Sysv64 => Some("sysv"),
        SignatureConv::Ms64 => Some("ms64"),
        SignatureConv::Cdecl
        | SignatureConv::Stdcall
        | SignatureConv::Fastcall
        | SignatureConv::Thiscall
        | SignatureConv::Vectorcall
        | SignatureConv::Pascal => Some("x86_32"),
        SignatureConv::Unknown => None,
    }
}

fn conv_lang_mismatch(db: &Database, conv: SignatureConv, lang: SignatureLang) -> bool {
    let ctx_conv = conv_for_db(db);
    let conv_bad = conv_family(ctx_conv).is_some()
        && conv_family(conv).is_some()
        && conv_family(ctx_conv) != conv_family(conv);
    let lang_bad =
        lang != SignatureLang::C && !matches!(db.format.as_str(), "pe" | "elf" | "macho");
    conv_bad || lang_bad
}

fn stdcall_cleanup(insns: &[Instruction]) -> bool {
    insns.iter().any(|ins| {
        ins.mnemonic.eq_ignore_ascii_case("ret")
            && ins.operands.trim().parse::<u32>().is_ok_and(|imm| imm > 0)
    })
}

fn call_observation(
    abi: Abi,
    insns: &[Instruction],
    call_idx: usize,
    lookback: usize,
) -> Option<CallObs> {
    match abi {
        Abi::Cdecl32 | Abi::Stdcall32 => stack_observation(insns, call_idx, lookback, 0),
        Abi::Fastcall32 => fastcall_observation(insns, call_idx, lookback, 2),
        Abi::Thiscall32 => fastcall_observation(insns, call_idx, lookback, 1),
        Abi::Pascal32 => pascal_observation(insns, call_idx, lookback),
        Abi::SysV64 | Abi::Ms64 => reg_observation(abi, insns, call_idx, lookback),
        Abi::Rules(rules) => table_observation(rules, insns, call_idx, lookback),
    }
}

fn is_flow_boundary(ins: &Instruction) -> bool {
    matches!(
        ins.kind,
        InstrKind::Call | InstrKind::Jump | InstrKind::CondJump | InstrKind::Ret
    )
}

fn is_mem_operand(s: &str) -> bool {
    s.starts_with('[') || s.contains("[r") || s.starts_with("qword ") || s.starts_with("dword ")
}

fn dest_matches_reg(dest: &str, reg: &str) -> bool {
    let d = dest
        .trim()
        .trim_start_matches("qword ")
        .trim_start_matches("dword ")
        .to_ascii_lowercase();
    let r = reg.to_ascii_lowercase();
    if d == r {
        return true;
    }
    // A 32/16/8-bit subregister of a 64-bit argument register
    // (`edi` for `rdi`, `ecx` for `rcx`, `r8d` for `r8`) also sets
    // the argument slot.
    if r.starts_with('r') && r[1..].parse::<u8>().is_ok() {
        return d == format!("{r}d") || d == format!("{r}w") || d == format!("{r}b");
    }
    if r.starts_with('r') && r.len() > 1 {
        let low = &r[1..];
        return d == format!("e{low}")
            || d == low
            || d == format!("{low}l")
            || d == format!("{low}h");
    }
    false
}

fn reg_width(reg: &str) -> usize {
    let r = reg.to_ascii_lowercase();
    if r.starts_with("xmm") {
        return 8;
    }
    if r.starts_with('r')
        && (r[1..]
            .trim_end_matches(['d', 'w', 'b'])
            .parse::<u8>()
            .is_ok()
            || matches!(
                r.as_str(),
                "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp"
            ))
    {
        if r.ends_with('d') {
            return 4;
        }
        if r.ends_with('w') {
            return 2;
        }
        if r.ends_with('b') {
            return 1;
        }
        return 8;
    }
    if matches!(
        r.as_str(),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp"
    ) {
        return 4;
    }
    8
}

fn arg_type_from_write(mnemonic: &str, reg: &str) -> &'static str {
    let m = mnemonic.to_ascii_lowercase();
    let width = reg_width(reg);
    if reg.to_ascii_lowercase().starts_with("xmm") {
        return if m == "movss" || m.starts_with("cvt") {
            "float"
        } else {
            "double"
        };
    }
    match m.as_str() {
        "movzx" => {
            if width == 8 {
                "unsigned __int64"
            } else if width == 4 {
                "unsigned int"
            } else {
                "int"
            }
        }
        "movsx" | "movsxd" => {
            if width == 8 {
                "__int64"
            } else {
                "int"
            }
        }
        _ if width == 8 => "__int64",
        _ => "int",
    }
}

fn reg_observation(
    abi: Abi,
    insns: &[Instruction],
    call_idx: usize,
    lookback: usize,
) -> Option<CallObs> {
    let gp: &[&str] = match abi {
        Abi::Ms64 => &WIN64_GP,
        _ => &SYSV_GP,
    };
    let xmm: &[&str] = match abi {
        Abi::SysV64 => &SYSV_XMM,
        Abi::Ms64 => &WIN64_XMM,
        _ => &[],
    };
    let mut gp_types: Vec<Option<String>> = vec![None; gp.len()];
    let mut xmm_types: Vec<Option<String>> = vec![None; xmm.len()];
    let start = call_idx.saturating_sub(lookback);
    for ins in insns[start..call_idx].iter().rev() {
        if is_flow_boundary(ins) {
            break;
        }
        let m = ins.mnemonic.to_ascii_lowercase();
        if !matches!(
            m.as_str(),
            "mov"
                | "movzx"
                | "movsx"
                | "movsxd"
                | "lea"
                | "xor"
                | "add"
                | "sub"
                | "or"
                | "and"
                | "shl"
                | "shr"
                | "sar"
                | "movsd"
                | "movss"
                | "movaps"
                | "movapd"
                | "movups"
                | "movupd"
                | "movq"
                | "cvtsi2sd"
                | "cvtsi2ss"
        ) {
            continue;
        }
        let dest = ins.operands.split(',').next().unwrap_or("").trim();
        if is_mem_operand(dest) {
            continue;
        }
        for (i, reg) in gp.iter().enumerate() {
            if gp_types[i].is_none() && dest_matches_reg(dest, reg) {
                gp_types[i] = Some(arg_type_from_write(&m, dest).to_string());
            }
        }
        for (i, reg) in xmm.iter().enumerate() {
            if xmm_types[i].is_none() && dest.eq_ignore_ascii_case(reg) {
                xmm_types[i] = Some(arg_type_from_write(&m, reg).to_string());
            }
        }
    }
    // Contiguous prefix only; a hole means an argument setup was not
    // observed and the count is uncertain.
    let gp_count = gp_types.iter().take_while(|t| t.is_some()).count();
    let xmm_count = xmm_types.iter().take_while(|t| t.is_some()).count();
    let n = gp_count.max(xmm_count);
    let mut types = Vec::with_capacity(n);
    for i in 0..n {
        let ty = gp_types
            .get(i)
            .and_then(|t| t.clone())
            .or_else(|| xmm_types.get(i).and_then(|t| t.clone()))?;
        types.push(ty);
    }
    Some(CallObs {
        types,
        ignores_return: ignores_return_value(insns, call_idx),
    })
}

/// Collect 32-bit stack arguments from `push` or `[esp+4]` writes.
/// `gp_slots` is the number of leading arguments passed in registers
/// (0 for cdecl/stdcall/pascal, 2 for fastcall, 1 for thiscall).
fn stack_observation(
    insns: &[Instruction],
    call_idx: usize,
    lookback: usize,
    gp_slots: usize,
) -> Option<CallObs> {
    let start = call_idx.saturating_sub(lookback);
    let mut pushes: Vec<String> = Vec::new();
    let mut slots: Vec<Option<String>> = Vec::new();
    for ins in insns[start..call_idx].iter().rev() {
        if is_flow_boundary(ins) {
            break;
        }
        let m = ins.mnemonic.to_ascii_lowercase();
        let ops = ins.operands.to_ascii_lowercase();
        if m == "add" && (ops.starts_with("rsp") || ops.starts_with("esp")) {
            break;
        }
        if m == "push" {
            if pushes.len() >= MAX_PUSHES {
                return None;
            }
            pushes.push("int".to_string());
            continue;
        }
        if m == "mov" {
            if let Some(rest) = ops.strip_prefix("[esp")
                && let Some((disp, _)) = rest.split_once(']')
            {
                let disp = disp.trim().trim_start_matches('+');
                let off = if disp.is_empty() {
                    0usize
                } else {
                    let v = disp.parse::<usize>().ok()?;
                    if v % 4 != 0 {
                        continue;
                    }
                    v / 4
                };
                if off >= MAX_PUSHES {
                    return None;
                }
                if slots.len() <= off {
                    slots.resize(off + 1, None);
                }
                slots[off] = Some("int".to_string());
            }
        }
    }
    let stack_args = if !pushes.is_empty() && slots.iter().any(|s| s.is_some()) {
        return None;
    } else if !pushes.is_empty() {
        pushes.reverse();
        pushes
    } else {
        let n = slots.iter().take_while(|s| s.is_some()).count();
        if slots[..n].iter().any(|s| s.is_none()) {
            return None;
        }
        slots[..n].iter().filter_map(|s| s.clone()).collect()
    };
    let mut types = vec!["int".to_string(); gp_slots];
    types.extend(stack_args);
    Some(CallObs {
        types,
        ignores_return: ignores_return_value(insns, call_idx),
    })
}

/// `fastcall` (`ecx`, `edx` + stack) and `thiscall` (`ecx` + stack).
/// `gp_max` is 2 for fastcall, 1 for thiscall.
fn fastcall_observation(
    insns: &[Instruction],
    call_idx: usize,
    lookback: usize,
    gp_max: usize,
) -> Option<CallObs> {
    let start = call_idx.saturating_sub(lookback);
    let mut regs: Vec<Option<String>> = vec![None; gp_max];
    for ins in insns[start..call_idx].iter().rev() {
        if is_flow_boundary(ins) {
            break;
        }
        let m = ins.mnemonic.to_ascii_lowercase();
        if !matches!(m.as_str(), "mov" | "movzx" | "movsx" | "lea" | "xor") {
            continue;
        }
        let dest = ins.operands.split(',').next().unwrap_or("").trim();
        if is_mem_operand(dest) {
            continue;
        }
        let d = dest.to_ascii_lowercase();
        if regs[0].is_none() && (d == "ecx" || d == "cx" || d == "cl") {
            regs[0] = Some("int".to_string());
        } else if gp_max >= 2 && regs[1].is_none() && (d == "edx" || d == "dx" || d == "dl") {
            regs[1] = Some("int".to_string());
        }
    }
    // A register argument must be evidenced; scratch writes are not
    // enough to claim a `this`/`fastcall` argument.
    let gp_slots = regs.iter().take_while(|r| r.is_some()).count();
    if regs[..gp_slots].iter().any(|r| r.is_none()) || gp_slots == 0 {
        return None;
    }
    stack_observation(insns, call_idx, lookback, gp_slots)
}

/// Delphi/Pascal `register`: `eax`, `edx`, `ecx` then stack. Low
/// confidence — those registers are also common scratch registers, so
/// mismatches/conventions downgrade the required call-site count.
fn pascal_observation(insns: &[Instruction], call_idx: usize, lookback: usize) -> Option<CallObs> {
    let start = call_idx.saturating_sub(lookback);
    let regs = ["eax", "edx", "ecx"];
    let mut seen = vec![false; regs.len()];
    for ins in insns[start..call_idx].iter().rev() {
        if is_flow_boundary(ins) {
            break;
        }
        let m = ins.mnemonic.to_ascii_lowercase();
        if !matches!(m.as_str(), "mov" | "movzx" | "movsx" | "lea" | "xor") {
            continue;
        }
        let dest = ins
            .operands
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if is_mem_operand(&dest) {
            continue;
        }
        for (i, reg) in regs.iter().enumerate() {
            if !seen[i] && (dest == *reg || dest == format!("{}x", &reg[1..2])) {
                seen[i] = true;
            }
        }
    }
    let gp_slots = seen.iter().take_while(|s| **s).count();
    stack_observation(insns, call_idx, lookback, gp_slots)
}

fn table_reg_key(reg: &str) -> String {
    reg.trim()
        .trim_start_matches(['$', '%'])
        .to_ascii_lowercase()
}

fn table_dest_matches(dest: &str, rules: &'static AbiRules, slot: usize) -> bool {
    let Some(reg) = rules.int_arg_regs.get(slot) else {
        return false;
    };
    let d = table_reg_key(dest);
    let r = table_reg_key(reg);
    if d == r {
        return true;
    }
    if let Some(rest) = r.strip_prefix('x')
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
        && d == format!("w{rest}")
    {
        return true;
    }
    if let Some(rest) = r.strip_prefix('a')
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
        && let Ok(n) = rest.parse::<usize>()
        && d == format!("x{}", 10 + n)
    {
        return true;
    }
    false
}

fn table_reg_width(dest: &str, rules: &'static AbiRules) -> usize {
    let d = table_reg_key(dest);
    if let Some(rest) = d.strip_prefix('w')
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return 4;
    }
    if let Some(rest) = d.strip_prefix('x')
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return if rules.pointer_bits >= 64 { 8 } else { 4 };
    }
    if rules.pointer_bits >= 64 { 8 } else { 4 }
}

fn table_arg_type(mnemonic: &str, dest: &str, rules: &'static AbiRules) -> &'static str {
    let m = mnemonic.to_ascii_lowercase();
    if matches!(
        m.as_str(),
        "ldrb"
            | "ldurb"
            | "ldrh"
            | "ldurh"
            | "lbu"
            | "lbzu"
            | "lhu"
            | "lhzu"
            | "lbz"
            | "lhz"
            | "lha"
    ) {
        return "int";
    }
    if table_reg_width(dest, rules) >= 8 {
        "__int64"
    } else {
        "int"
    }
}

fn is_table_write_mnemonic(mnemonic: &str) -> bool {
    let m = mnemonic.to_ascii_lowercase();
    if m.starts_with("ldr")
        || m.starts_with("ldur")
        || m.starts_with("ldp")
        || m.starts_with("ldxr")
        || m.starts_with("ldar")
        || m.starts_with("ldax")
        || m.starts_with("ld.")
        || m.starts_with("lw.")
    {
        return true;
    }
    let base = m.split('.').next().unwrap_or(&m);
    matches!(
        base,
        "mov"
            | "movz"
            | "movn"
            | "movk"
            | "movw"
            | "movt"
            | "movs"
            | "move"
            | "mv"
            | "mr"
            | "mvn"
            | "li"
            | "la"
            | "lla"
            | "lis"
            | "lui"
            | "adr"
            | "adrp"
            | "auipc"
            | "ld"
            | "lda"
            | "lw"
            | "lwu"
            | "lwz"
            | "lwzu"
            | "lwa"
            | "lb"
            | "lbu"
            | "lbz"
            | "lbzu"
            | "lh"
            | "lhu"
            | "lhz"
            | "lha"
            | "add"
            | "addi"
            | "addiu"
            | "addu"
            | "adds"
            | "dadd"
            | "daddi"
            | "daddiu"
            | "daddu"
            | "sub"
            | "subi"
            | "subiu"
            | "subu"
            | "subs"
            | "dsub"
            | "dsubu"
            | "and"
            | "andi"
            | "ands"
            | "andn"
            | "or"
            | "ori"
            | "orr"
            | "orrs"
            | "orn"
            | "orns"
            | "eor"
            | "eori"
            | "xor"
            | "xori"
            | "not"
            | "neg"
            | "negw"
            | "sll"
            | "slli"
            | "slliw"
            | "sllw"
            | "srl"
            | "srli"
            | "srliw"
            | "srlw"
            | "sra"
            | "srai"
            | "sraiw"
            | "sraw"
            | "lsl"
            | "lsr"
            | "asr"
            | "rol"
            | "ror"
            | "mul"
            | "mulu"
            | "mull"
            | "madd"
            | "msub"
            | "div"
            | "divu"
            | "rem"
            | "remu"
            | "slt"
            | "slti"
            | "sltiu"
            | "sltu"
            | "seqz"
            | "snez"
            | "sltz"
            | "sgtz"
            | "sext"
            | "zext"
            | "rev"
            | "rev16"
            | "rev32"
            | "rbit"
            | "clz"
            | "ctz"
            | "popcnt"
            | "bswap"
            | "csel"
            | "csinc"
            | "csinv"
            | "csneg"
            | "cset"
            | "csetm"
            | "cinc"
            | "cinv"
            | "cneg"
            | "ext"
            | "ins"
            | "bfi"
            | "bfc"
            | "ubfx"
            | "sbfx"
            | "uxth"
            | "uxtb"
            | "sxth"
            | "sxtb"
            | "mfhi"
            | "mflo"
    )
}

fn table_observation(
    rules: &'static AbiRules,
    insns: &[Instruction],
    call_idx: usize,
    lookback: usize,
) -> Option<CallObs> {
    let mut gp_types: Vec<Option<String>> = vec![None; rules.int_arg_regs.len()];
    let start = call_idx.saturating_sub(lookback);
    for ins in insns[start..call_idx].iter().rev() {
        if is_flow_boundary(ins) {
            break;
        }
        let m = ins.mnemonic.to_ascii_lowercase();
        if !is_table_write_mnemonic(&m) {
            continue;
        }
        let dest = ins.operands.split(',').next().unwrap_or("").trim();
        if is_mem_operand(dest) {
            continue;
        }
        for (i, ty) in gp_types.iter_mut().enumerate() {
            if ty.is_none() && table_dest_matches(dest, rules, i) {
                *ty = Some(table_arg_type(&m, dest, rules).to_string());
            }
        }
    }
    let count = gp_types.iter().take_while(|t| t.is_some()).count();
    let mut types = Vec::with_capacity(count);
    for ty in gp_types.into_iter().take(count) {
        types.push(ty?);
    }
    Some(CallObs {
        types,
        ignores_return: ignores_return_value_table(rules, insns, call_idx),
    })
}

fn return_reg_candidates(rules: &'static AbiRules) -> Vec<String> {
    let mut out = Vec::new();
    for reg in rules.return_regs {
        let key = table_reg_key(reg);
        if key.is_empty() || out.contains(&key) {
            continue;
        }
        out.push(key.clone());
        if let Some(rest) = key.strip_prefix('x')
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_digit())
        {
            let w = format!("w{rest}");
            if !out.contains(&w) {
                out.push(w);
            }
        }
        if let Some(rest) = key.strip_prefix('a')
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_digit())
            && let Ok(n) = rest.parse::<usize>()
        {
            let x = format!("x{}", 10 + n);
            if !out.contains(&x) {
                out.push(x);
            }
        }
    }
    out
}

fn operand_mentions_reg(operands: &str, reg: &str) -> bool {
    operands
        .to_ascii_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| table_reg_key(tok) == reg)
}

fn ignores_return_value_table(
    rules: &'static AbiRules,
    insns: &[Instruction],
    call_idx: usize,
) -> bool {
    let candidates = return_reg_candidates(rules);
    if candidates.is_empty() {
        return false;
    }
    let end = (call_idx + 1 + MAX_RETURN_CHECK).min(insns.len());
    for ins in &insns[call_idx + 1..end] {
        if is_flow_boundary(ins) {
            break;
        }
        let reads = candidates
            .iter()
            .any(|reg| operand_mentions_reg(&ins.operands, reg));
        if !reads {
            continue;
        }
        let m = ins.mnemonic.to_ascii_lowercase();
        let dest = table_reg_key(ins.operands.split(',').next().unwrap_or("").trim());
        let dest_is_return = candidates.iter().any(|reg| *reg == dest);
        let source = ins.operands.split_once(',').map_or("", |(_, rhs)| rhs);
        let source_reads_return = candidates
            .iter()
            .any(|reg| operand_mentions_reg(source, reg));
        let pure_write = is_table_write_mnemonic(&m) && dest_is_return && !source_reads_return;
        if !pure_write {
            return false;
        }
    }
    true
}

/// True when no instruction after the call reads `rax`/`eax` before it
/// is overwritten within [`MAX_RETURN_CHECK`] instructions.
fn ignores_return_value(insns: &[Instruction], call_idx: usize) -> bool {
    let end = (call_idx + 1 + MAX_RETURN_CHECK).min(insns.len());
    for ins in &insns[call_idx + 1..end] {
        if is_flow_boundary(ins) {
            break;
        }
        let ops = ins.operands.to_ascii_lowercase();
        let reads =
            ops.contains("rax") || ops.contains("eax") || ops.contains("al") || ops.contains("ah");
        if !reads {
            continue;
        }
        let dest = ins
            .operands
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let pure_write = matches!(ins.mnemonic.to_ascii_lowercase().as_str(), "mov" | "xor")
            && (dest == "rax" || dest == "eax")
            && !ins
                .operands
                .split(',')
                .nth(1)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
                .contains("rax");
        if !pure_write {
            return false;
        }
    }
    true
}
