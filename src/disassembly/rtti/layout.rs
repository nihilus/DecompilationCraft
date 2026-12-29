//! RTTI field-layout recovery: member offsets from a constructor's
//! `[this+disp]` stores, merged over the base-class prefix the RTTI
//! walkers (`rtti`, `rtti_msvc`) already recovered.
//!
//! The existing walkers emit stub `LocalType`s (`size: 8`, one
//! `_vptr` field at 0, plus one `void*` slot field per vtable entry
//! whose offsets are vtable offsets, not instance offsets). This
//! module adds the instance side: [`layout_for_class`] infers own
//! (derived-part) fields and a total size estimate from a constructor
//! body, and [`register_layout`] merges the result into the stub
//! without disturbing `_vptr` or the slot fields.
//!
//! Inference rules (deliberately a simple linear textual pattern over
//! `Instruction.mnemonic`/`operands`, Intel syntax as produced by
//! `isa::x86_64`, e.g. `mov [rax+8], ecx`):
//!
//! * `this` starts seeded as `{rdi, rcx}` (SysV / MSVC first
//!   argument). `mov <reg>, <this-reg>` (the usual `mov rax, rdi` /
//!   `mov rax, rcx` prologue copy, or a callee-saved copy such as
//!   `mov rbx, rdi`) adds the destination register as a `this` alias;
//!   any other write to a register removes it. A `call` removes the
//!   caller-saved aliases (`rax`, `rcx`, `rdx`, `rsi`, `rdi`,
//!   `r8`..=`r11`) and keeps callee-saved ones (`rbx`, `rbp`,
//!   `r12`..=`r15`). Scanning stops at `ret`.
//! * A store counts when the mnemonic is `mov` (or a sized/vector
//!   store spelling: `movb/w/l/q`, `movss`, `movsd`, `movups`,
//!   `movaps`, `movdqu`, `movdqa`) and the *first* operand is exactly
//!   `[<this-reg>+disp]` / `[<this-reg>-disp]` / `[<this-reg>]` with
//!   an optional `byte|word|dword|qword|xword ptr` prefix. No index,
//!   scale, segment or RIP-relative form matches. Loads (`mov reg,
//!   [this+disp]`) never count; a field only ever read in the ctor is
//!   invisible here.
//! * Store width (`size_hint`): size prefix, else mnemonic suffix,
//!   else source-register width (`al`=1, `ax`=2, `eax`=4, `rax`=8,
//!   `xmm`=16, ...), else `ptr_size` (unsized immediate / memory
//!   source -- ambiguous in the text; the sized spellings the
//!   disassembler emits for immediates win when present). Repeated
//!   stores to one offset merge to the widest width.
//! * Bases occupy the prefix: `base_end` is the max `offset+size`
//!   over non-virtual bases (offsets are the RTTI-reported ones, so a
//!   secondary base at a nonzero offset keeps its place). Stores at
//!   `offset < base_end` are base-internal (the base ctor owns them)
//!   and are dropped; stores at `offset == 0` are also dropped when
//!   the class has a vtable (that store is the `_vptr` initialisation
//!   the stubs already model). Virtual bases are excluded from the
//!   prefix: their complete-object offset is vbtable-adjusted at run
//!   time, so `base_end` does not count them.
//! * Total size is `max(base_end, own-field ends, ptr_size if a
//!   vtable exists)` rounded up to `ptr_size`, with a `ptr_size`
//!   floor (the existing stubs' convention). The vtable slot count
//!   deliberately does *not* feed the size: slots live outside the
//!   object, so a vtable-only class (no ctor hint) yields no own
//!   fields and only the base/vptr floor. It is carried through for
//!   logging and the `_vptr` decision above.
//!
//! Limits: linear scan only (no basic-block or path sensitivity; a
//! `this` alias copied on one branch is trusted on the fall-through);
//! AT&T-syntax operand text (`mov %rdx, (%rax)`) does not match;
//! non-`mov` field initialisers (`pxor [rax+8], xmm0`, `memset`
//! calls, stores through a `this` copy held in memory) are missed;
//! alignment/padding between fields is not modelled (gaps stay
//! gaps, `size_hint` is the widest store width, never gap-derived);
//! writes at or beyond 1 MiB are dropped as implausible for one
//! object. Offsets are absolute from the complete-object `this`, so
//! with a 24-byte base the first own field is at 24 -- stores at
//! `[this+8]`/`[this+16]` in that ctor are base fields, not own ones.

use std::collections::{BTreeMap, HashSet};

use crate::model::{Database, Instruction, LocalType};

/// Total `LocalType` fields per class at most; mirrors the cap in
/// `rtti.rs`/`rtti_msvc.rs` so merged types stay uniform.
const MAX_LOCAL_TYPE_FIELDS: usize = 64;
/// Field offsets at or beyond this are dropped (mirrors the Delphi
/// walker's 1 MiB instance-size cap): one object is not this large,
/// and a huge displacement means the base register was mis-tracked.
const MAX_FIELD_OFFSET: usize = 1 << 20;

/// One base class as recovered from RTTI: `offset`/`size` in the
/// complete object and whether it is a virtual base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseClassInfo {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    pub is_virtual: bool,
}

impl BaseClassInfo {
    pub fn new(name: &str, offset: usize, size: usize) -> Self {
        Self {
            name: name.to_string(),
            offset,
            size,
            is_virtual: false,
        }
    }

    pub fn virtual_base(name: &str, offset: usize, size: usize) -> Self {
        Self {
            name: name.to_string(),
            offset,
            size,
            is_virtual: true,
        }
    }
}

/// One inferred own (derived-part) member field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredField {
    pub offset: usize,
    /// Widest store width seen at this offset; a hint, not a type.
    pub size_hint: usize,
    /// `field_N`, N sequential over the emitted own fields.
    pub name: String,
}

/// The layout inferred for one class; own fields only (base fields
/// belong to the base classes' own `LocalType`s).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassLayout {
    pub name: String,
    /// Total size estimate in bytes (see module docs).
    pub size: usize,
    pub fields: Vec<RecoveredField>,
    /// End of the non-virtual base prefix own fields must clear.
    pub base_end: usize,
    pub vtable_slot_count: usize,
    pub methods: Vec<String>,
    pub ptr_size: usize,
}

impl ClassLayout {
    /// `(type, name, offset)` triples in `LocalType.fields` shape.
    /// The type string is a width hint only (`void*` for a
    /// pointer-sized store on this target).
    pub fn field_tuples(&self) -> Vec<(String, String, usize)> {
        self.fields
            .iter()
            .map(|f| {
                let ty = match (f.size_hint, self.ptr_size) {
                    (1, _) => "u8".to_string(),
                    (2, _) => "u16".to_string(),
                    (4, _) => "u32".to_string(),
                    (8, 8) => "void*".to_string(),
                    (8, _) => "u64".to_string(),
                    (16, _) => "u128".to_string(),
                    (n, _) => format!("u8[{n}]"),
                };
                (ty, f.name.clone(), f.offset)
            })
            .collect()
    }
}

/// Infer a class layout from its bases, vtable/method facts and an
/// optional constructor body. Pure: no database access.
pub fn layout_for_class(
    class_name: &str,
    bases: &[BaseClassInfo],
    vtable_slot_count: usize,
    method_names: &[String],
    ctor: Option<&[Instruction]>,
    ptr_size: usize,
) -> ClassLayout {
    let ptr_size = if ptr_size == 0 { 8 } else { ptr_size };
    let base_end = bases
        .iter()
        .filter(|b| !b.is_virtual)
        .map(|b| b.offset.saturating_add(b.size))
        .max()
        .unwrap_or(0);
    let has_vtable = vtable_slot_count > 0;

    let raw = ctor
        .map(|c| scan_ctor_field_writes(c, ptr_size))
        .unwrap_or_default();
    let mut fields: Vec<RecoveredField> = Vec::new();
    for f in raw {
        if f.offset < base_end {
            continue; // base-internal store; the base ctor owns it
        }
        if has_vtable && f.offset == 0 {
            continue; // _vptr initialisation, already in the stub
        }
        let name = format!("field_{}", fields.len());
        fields.push(RecoveredField {
            offset: f.offset,
            size_hint: f.size_hint,
            name,
        });
    }

    // ptr_size floor: the _vptr word / stub convention, vtable or not.
    let mut end = base_end.max(ptr_size);
    for f in &fields {
        end = end.max(f.offset.saturating_add(f.size_hint));
    }
    let size = end.div_ceil(ptr_size) * ptr_size;

    ClassLayout {
        name: class_name.to_string(),
        size,
        fields,
        base_end,
        vtable_slot_count,
        methods: method_names.to_vec(),
        ptr_size,
    }
}

/// Merge `layout` into `db.local_types`: create the stub-shaped type
/// when missing, otherwise grow its size and append fields whose
/// offset and name are both unused, up to the shared 64-field cap.
/// Existing `_vptr`/vtable slot fields win offset collisions (the
/// RTTI walkers' slot fields keep their offsets). Returns true when
/// a new `LocalType` was created. Idempotent.
pub fn register_layout(db: &mut Database, layout: &ClassLayout) -> bool {
    let created = !db.local_types.iter().any(|t| t.name == layout.name);
    if created {
        db.local_types.push(LocalType {
            name: layout.name.clone(),
            size: layout.size,
            fields: Vec::new(),
        });
    }
    let ty = db
        .local_types
        .iter_mut()
        .find(|t| t.name == layout.name)
        .expect("layout type just ensured");
    ty.size = ty.size.max(layout.size);
    for field in layout.field_tuples() {
        if ty.fields.len() >= MAX_LOCAL_TYPE_FIELDS {
            break;
        }
        if ty.fields.iter().any(|f| f.2 == field.2 || f.1 == field.1) {
            continue;
        }
        ty.fields.push(field);
    }
    created
}

/// The raw `[this+disp]` writes in one constructor body, before
/// base-prefix filtering, sorted by offset with `field_N` names in
/// offset order. See the module docs for the tracked pattern.
pub fn scan_ctor_field_writes(ctor: &[Instruction], ptr_size: usize) -> Vec<RecoveredField> {
    let ptr_size = if ptr_size == 0 { 8 } else { ptr_size };
    let mut this_regs: HashSet<String> =
        ["rdi".to_string(), "rcx".to_string()].into_iter().collect();
    let mut writes: BTreeMap<usize, usize> = BTreeMap::new();

    for ins in ctor {
        let mnemonic = ins.mnemonic.trim().to_ascii_lowercase();
        if mnemonic == "ret" || mnemonic == "iret" || mnemonic == "iretq" {
            break;
        }
        if mnemonic == "call" {
            // Caller-saved aliases die here; callee-saved copies
            // (rbx, rbp, r12-r15) survive, as in the real prologue.
            this_regs.retain(|r| !is_caller_saved(r));
            continue;
        }
        let ops = split_operands(&ins.operands);
        if mnemonic == "mov" {
            track_this_alias(&mut this_regs, &ops);
        }
        if !is_store_mnemonic(&mnemonic) || ops.is_empty() {
            continue;
        }
        let Some(dst) = ops.first() else { continue };
        let Some((disp, ptr_size_of_dst)) = parse_this_disp(dst, &this_regs) else {
            continue;
        };
        if disp < 0 {
            continue;
        }
        let offset = disp as usize;
        if offset >= MAX_FIELD_OFFSET {
            continue;
        }
        let src = ops.get(1).map(|s| s.as_str()).unwrap_or("");
        let size_hint = ptr_size_of_dst
            .or_else(|| mnemonic_size(&mnemonic))
            .or_else(|| reg_width(src.trim()))
            .unwrap_or(ptr_size)
            .max(1);
        let slot = writes.entry(offset).or_insert(0);
        *slot = (*slot).max(size_hint);
    }

    writes
        .into_iter()
        .enumerate()
        .map(|(i, (offset, size_hint))| RecoveredField {
            offset,
            size_hint,
            name: format!("field_{i}"),
        })
        .collect()
}

/// `mov <reg>, <this-reg>` promotes the destination to a `this`
/// alias; any other register-destination `mov` demotes it.
/// Memory-destination `mov`s (the stores we scan for) touch neither.
fn track_this_alias(this_regs: &mut HashSet<String>, ops: &[String]) {
    if ops.len() != 2 {
        return;
    }
    let Some(dst) = canonical_reg(ops[0].trim().to_ascii_lowercase().as_str()) else {
        return;
    };
    let src = ops[1].trim().to_ascii_lowercase();
    if canonical_reg(&src).is_some_and(|s| this_regs.contains(&s)) {
        this_regs.insert(dst);
    } else {
        this_regs.remove(&dst);
    }
}

fn is_caller_saved(reg64: &str) -> bool {
    matches!(
        reg64,
        "rax" | "rcx" | "rdx" | "rsi" | "rdi" | "r8" | "r9" | "r10" | "r11"
    )
}

fn is_store_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "mov"
            | "movb"
            | "movw"
            | "movl"
            | "movq"
            | "movss"
            | "movsd"
            | "movups"
            | "movaps"
            | "movdqu"
            | "movdqa"
    )
}

/// Store width implied by an AT&T-style suffix spelling, when any.
fn mnemonic_size(mnemonic: &str) -> Option<usize> {
    match mnemonic {
        "movb" => Some(1),
        "movw" => Some(2),
        "movl" | "movss" => Some(4),
        "movq" | "movsd" => Some(8),
        "movups" | "movaps" | "movdqu" | "movdqa" => Some(16),
        _ => None,
    }
}

/// Split an operand string on commas outside `[...]`.
fn split_operands(operands: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in operands.chars() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur = String::new();
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Parse a destination operand of the exact form
/// `[<ptr-size-prefix>][<this-reg>(+/-disp)?]`; returns the signed
/// displacement and the width from a `byte ptr`-style prefix.
fn parse_this_disp(dst: &str, this_regs: &HashSet<String>) -> Option<(i64, Option<usize>)> {
    let lower = dst.trim().to_ascii_lowercase();
    let (inner_all, width) = strip_size_prefix(&lower);
    let inner_all = inner_all.trim();
    let inner = inner_all.strip_prefix('[')?.strip_suffix(']')?;
    let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    let sep = compact.find(['+', '-']).unwrap_or(compact.len());
    let (reg, rest) = compact.split_at(sep);
    let canonical = canonical_reg(reg)?;
    if !this_regs.contains(&canonical) {
        return None;
    }
    if rest.is_empty() {
        return Some((0, width));
    }
    let (sign, digits) = match &rest[..1] {
        "+" => (1i64, &rest[1..]),
        "-" => (-1i64, &rest[1..]),
        _ => return None,
    };
    let value = parse_number(digits)?;
    if value > i64::MAX as u64 {
        return None;
    }
    Some((sign * value as i64, width))
}

fn strip_size_prefix(s: &str) -> (&str, Option<usize>) {
    for (prefix, size) in [
        ("byte ptr", 1usize),
        ("word ptr", 2),
        ("dword ptr", 4),
        ("qword ptr", 8),
        ("xword ptr", 16),
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return (rest.trim_start(), Some(size));
        }
    }
    (s, None)
}

/// Decimal or `0x`-hex unsigned literal, whole string only.
fn parse_number(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
}

/// The 64-bit register family a register spelling belongs to
/// (`eax`/`ax`/`al`/`ah` -> `rax`, `r8d` -> `r8`), if any.
fn canonical_reg(reg: &str) -> Option<String> {
    let family = match reg {
        "rax" | "eax" | "ax" | "al" | "ah" => "rax",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "rbx",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "rcx",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "rdx",
        "rsi" | "esi" | "si" | "sil" => "rsi",
        "rdi" | "edi" | "di" | "dil" => "rdi",
        "rbp" | "ebp" | "bp" | "bpl" => "rbp",
        "rsp" | "esp" | "sp" | "spl" => "rsp",
        _ => return extended_family(reg),
    };
    Some(family.to_string())
}

fn extended_family(reg: &str) -> Option<String> {
    let rest = reg.strip_prefix('r')?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let n: u32 = digits.parse().ok()?;
    if !(8..=15).contains(&n) {
        return None;
    }
    match &rest[digits.len()..] {
        "" | "b" | "w" | "d" => Some(format!("r{n}")),
        _ => None,
    }
}

/// Width in bytes of a register spelling, for store-size inference.
fn reg_width(reg: &str) -> Option<usize> {
    let reg = reg.trim().to_ascii_lowercase();
    if let Some(vec) = reg
        .strip_prefix('x')
        .or_else(|| reg.strip_prefix('y'))
        .or_else(|| reg.strip_prefix('z'))
    {
        if !vec.is_empty() && vec.bytes().all(|b| b.is_ascii_digit()) {
            return Some(match reg.as_bytes()[0] {
                b'x' => 16,
                b'y' => 32,
                _ => 64,
            });
        }
    }
    match reg.as_str() {
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl" => {
            Some(1)
        }
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => Some(2),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" => Some(4),
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" => Some(8),
        _ => {
            let rest = reg.strip_prefix('r')?;
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            match &rest[digits.len()..] {
                "b" => Some(1),
                "w" => Some(2),
                "d" => Some(4),
                "" => Some(8),
                _ => None,
            }
        }
    }
}
