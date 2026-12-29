//! Java class/JAR/source loader.
//! - .class: 0xCAFEBABE magic, constant pool + methods + Code attribute.
//! - .jar:   ZIP container; stored and DEFLATED .class entries are inflated and parsed.
//! - .java:  source loaded as a single pseudo/text function (path-selected).

use super::BinaryFormat;
use crate::model::{Database, Function, Instruction, LocalType, PseudoLine};
use std::path::PathBuf;

pub struct JavaClassLoader;

#[derive(Clone, Debug)]
enum Cp {
    Empty,
    Utf8(String),
    Int(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    StringRef(u16),
    FieldRef(u16, u16),
    MethodRef(u16, u16),
    IfaceMethodRef(u16, u16),
    NameAndType(u16, u16),
    MethodHandle(u8, u16),
    MethodType(u16),
    InvokeDynamic(u16, u16),
    Dynamic(u16, u16),
    Module(u16),
    Package(u16),
}

#[derive(Clone, Debug, Default)]
struct CpPool {
    items: Vec<Cp>,
}

impl CpPool {
    fn get(&self, idx: u16) -> Option<&Cp> {
        self.items.get(idx as usize)
    }
    fn utf8(&self, idx: u16) -> Option<&str> {
        match self.get(idx)? {
            Cp::Utf8(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn class_name(&self, idx: u16) -> Option<String> {
        match self.get(idx)? {
            Cp::Class(n) => self.utf8(*n).map(|s| s.replace('/', ".")),
            _ => None,
        }
    }
    fn name_and_type(&self, idx: u16) -> Option<(String, String)> {
        match self.get(idx)? {
            Cp::NameAndType(n, d) => Some((self.utf8(*n)?.to_string(), self.utf8(*d)?.to_string())),
            _ => None,
        }
    }
    fn member_ref(&self, idx: u16) -> Option<(String, String, String)> {
        let (class_idx, nt_idx) = match self.get(idx)? {
            Cp::MethodRef(c, n) | Cp::FieldRef(c, n) | Cp::IfaceMethodRef(c, n) => (*c, *n),
            _ => return None,
        };
        let class = self
            .class_name(class_idx)
            .unwrap_or_else(|| format!("#{}", class_idx));
        let (name, desc) = self
            .name_and_type(nt_idx)
            .unwrap_or_else(|| (format!("#{}", nt_idx), String::new()));
        Some((class, name, desc))
    }
    /// Display string for a `CONSTANT_MethodHandle` entry (JVMS §4.4.8):
    /// the reference kind plus the referenced member, e.g.
    /// `REF_invokeStatic java.lang.invoke.StringConcatFactory.makeConcatWithConstants(...)`.
    fn method_handle_str(&self, idx: u16) -> String {
        match self.get(idx) {
            Some(Cp::MethodHandle(kind, ref_idx)) => {
                let kind_name = match kind {
                    1 => "REF_getField",
                    2 => "REF_getStatic",
                    3 => "REF_putField",
                    4 => "REF_putStatic",
                    5 => "REF_invokeVirtual",
                    6 => "REF_invokeStatic",
                    7 => "REF_invokeSpecial",
                    8 => "REF_newInvokeSpecial",
                    9 => "REF_invokeInterface",
                    _ => "REF_unknown",
                };
                match self.member_ref(*ref_idx) {
                    Some((c, n, d)) => format!("{kind_name} {c}.{n}{d}"),
                    None => format!("{kind_name} #{ref_idx}"),
                }
            }
            _ => format!("#{idx}"),
        }
    }
    /// `(name, descriptor, bootstrap_index)` of a
    /// `CONSTANT_InvokeDynamic` entry (JVMS §4.4.10).
    fn invoke_dynamic(&self, idx: u16) -> Option<(String, String, u16)> {
        match self.get(idx)? {
            Cp::InvokeDynamic(nt, bs) => {
                let (name, desc) = self.name_and_type(*nt)?;
                Some((name, desc, *bs))
            }
            _ => None,
        }
    }
    fn const_str(&self, idx: u16) -> String {
        match self.get(idx) {
            Some(Cp::Utf8(s)) => s.clone(),
            Some(Cp::Int(v)) => v.to_string(),
            Some(Cp::Float(v)) => v.to_string(),
            Some(Cp::Long(v)) => format!("{v}L"),
            Some(Cp::Double(v)) => v.to_string(),
            Some(Cp::StringRef(s)) => format!("\"{}\"", self.utf8(*s).unwrap_or("?")),
            Some(Cp::Class(c)) => self.utf8(*c).unwrap_or("?").replace('/', "."),
            Some(Cp::MethodRef(_, _))
            | Some(Cp::FieldRef(_, _))
            | Some(Cp::IfaceMethodRef(_, _)) => {
                if let Some((c, n, d)) = self.member_ref(idx) {
                    format!("{c}.{n}{d}")
                } else {
                    format!("#{idx}")
                }
            }
            Some(Cp::NameAndType(n, d)) => format!(
                "{}:{}",
                self.utf8(*n).unwrap_or("?"),
                self.utf8(*d).unwrap_or("?")
            ),
            Some(Cp::MethodHandle(_, _)) => self.method_handle_str(idx),
            Some(Cp::MethodType(d)) => self.utf8(*d).unwrap_or("?").to_string(),
            Some(Cp::InvokeDynamic(nt, _)) | Some(Cp::Dynamic(nt, _)) => {
                match self.name_and_type(*nt) {
                    Some((n, d)) => format!("{n}:{d}"),
                    None => format!("#{idx}"),
                }
            }
            _ => format!("#{idx}"),
        }
    }
}

fn rd_u1(b: &[u8], off: &mut usize) -> Option<u8> {
    let v = *b.get(*off)?;
    *off += 1;
    Some(v)
}
fn rd_u2(b: &[u8], off: &mut usize) -> Option<u16> {
    let v = u16::from_be_bytes(b.get(*off..*off + 2)?.try_into().ok()?);
    *off += 2;
    Some(v)
}
fn rd_u4(b: &[u8], off: &mut usize) -> Option<u32> {
    let v = u32::from_be_bytes(b.get(*off..*off + 4)?.try_into().ok()?);
    *off += 4;
    Some(v)
}
fn rd_i4(b: &[u8], off: &mut usize) -> Option<i32> {
    rd_u4(b, off).map(|v| v as i32)
}
fn rd_u8(b: &[u8], off: &mut usize) -> Option<u64> {
    let v = u64::from_be_bytes(b.get(*off..*off + 8)?.try_into().ok()?);
    *off += 8;
    Some(v)
}
fn rd_bytes<'a>(b: &'a [u8], off: &mut usize, n: usize) -> Option<&'a [u8]> {
    let s = b.get(*off..*off + n)?;
    *off += n;
    Some(s)
}

fn parse_cp(bytes: &[u8], off: &mut usize, count: u16) -> Result<CpPool, String> {
    let mut items: Vec<Cp> = Vec::with_capacity(count as usize);
    items.push(Cp::Empty); // 0 unused
    let mut i = 1u16;
    while i < count {
        let tag = rd_u1(bytes, off).ok_or("truncated constant pool")?;
        let cp = match tag {
            1 => {
                let len = rd_u2(bytes, off).ok_or("truncated utf8 len")? as usize;
                let data = rd_bytes(bytes, off, len).ok_or("truncated utf8")?;
                // Modified UTF-8; lossy is fine for display.
                Cp::Utf8(String::from_utf8_lossy(data).into_owned())
            }
            3 => Cp::Int(rd_i4(bytes, off).ok_or("truncated int")?),
            4 => Cp::Float(f32::from_bits(rd_u4(bytes, off).ok_or("truncated float")?)),
            5 => {
                let v = rd_u8(bytes, off).ok_or("truncated long")? as i64;
                items.push(Cp::Long(v));
                items.push(Cp::Empty);
                i += 2;
                continue;
            }
            6 => {
                let v = f64::from_bits(rd_u8(bytes, off).ok_or("truncated double")?);
                items.push(Cp::Double(v));
                items.push(Cp::Empty);
                i += 2;
                continue;
            }
            7 => Cp::Class(rd_u2(bytes, off).ok_or("truncated class")?),
            8 => Cp::StringRef(rd_u2(bytes, off).ok_or("truncated string")?),
            9 => {
                let a = rd_u2(bytes, off).ok_or("cp")?;
                let b = rd_u2(bytes, off).ok_or("cp")?;
                Cp::FieldRef(a, b)
            }
            10 => {
                let a = rd_u2(bytes, off).ok_or("cp")?;
                let b = rd_u2(bytes, off).ok_or("cp")?;
                Cp::MethodRef(a, b)
            }
            11 => {
                let a = rd_u2(bytes, off).ok_or("cp")?;
                let b = rd_u2(bytes, off).ok_or("cp")?;
                Cp::IfaceMethodRef(a, b)
            }
            12 => {
                let a = rd_u2(bytes, off).ok_or("cp")?;
                let b = rd_u2(bytes, off).ok_or("cp")?;
                Cp::NameAndType(a, b)
            }
            15 => {
                let k = rd_u1(bytes, off).ok_or("cp")?;
                let idx = rd_u2(bytes, off).ok_or("cp")?;
                Cp::MethodHandle(k, idx)
            }
            16 => Cp::MethodType(rd_u2(bytes, off).ok_or("cp")?),
            17 => {
                let bs = rd_u2(bytes, off).ok_or("cp")?;
                let nt = rd_u2(bytes, off).ok_or("cp")?;
                Cp::Dynamic(nt, bs)
            }
            18 => {
                let bs = rd_u2(bytes, off).ok_or("cp")?;
                let nt = rd_u2(bytes, off).ok_or("cp")?;
                Cp::InvokeDynamic(nt, bs)
            }
            19 => Cp::Module(rd_u2(bytes, off).ok_or("cp")?),
            20 => Cp::Package(rd_u2(bytes, off).ok_or("cp")?),
            _ => return Err(format!("unknown constant pool tag {tag} at index {i}")),
        };
        items.push(cp);
        i += 1;
    }
    Ok(CpPool { items })
}

#[derive(Clone, Debug)]
struct MethodInfo {
    access: u16,
    name: String,
    desc: String,
    signature: Option<RenderedMethodSignature>,
    signature_note: Option<String>,
    code: Option<CodeAttr>,
}

#[derive(Clone, Debug)]
struct FieldInfo {
    name: String,
    signature: Option<String>,
    signature_note: Option<String>,
}

#[derive(Clone, Debug)]
struct TypeParameter {
    name: String,
    bounds: Vec<String>,
}

#[derive(Clone, Debug)]
struct RenderedMethodSignature {
    type_params: Vec<TypeParameter>,
    params: Vec<String>,
    result: String,
    throws: Vec<String>,
}

#[derive(Clone, Debug)]
struct RenderedClassSignature {
    type_params: Vec<TypeParameter>,
    superclass: String,
    interfaces: Vec<String>,
}

#[derive(Clone, Debug)]
struct CodeAttr {
    max_stack: u16,
    max_locals: u16,
    code: Vec<u8>,
    exception_table: Vec<(u16, u16, u16, u16)>, // start,end,handler,catch_type
    line_numbers: Vec<(u16, u16)>,              // start_pc, line_number
    stack_maps: Vec<StackMapFrame>,
    attr_notes: Vec<String>, // nested attributes skipped as malformed
}

/// One `verification_type_info` (JVMS §4.7.4), unresolved: `payload` is
/// the cp index for `ITEM_Object` (tag 7) and the pc for
/// `ITEM_Uninitialized` (tag 8), 0 for the other tags.
#[derive(Clone, Debug)]
struct Vti {
    tag: u8,
    payload: u16,
}

/// One StackMapTable frame with the locals/stack snapshot it implies,
/// after applying chop/append/full semantics to the running state.
#[derive(Clone, Debug)]
struct StackMapFrame {
    pc: u32,
    kind: &'static str,
    locals: Vec<Vti>,
    stack: Vec<Vti>,
}

const MAX_STACK_MAP_FRAMES: usize = 1024;
const MAX_VTI_PER_LIST: usize = 1024;
const MAX_LINE_NUMBER_ENTRIES: usize = 4096;
const MAX_BOOTSTRAP_METHODS: usize = 4096;
const MAX_BOOTSTRAP_ARGS: usize = 1024;
const MAX_RECORD_COMPONENTS: usize = 4096;
const MAX_NEST_MEMBERS: usize = 4096;
const MAX_INNER_CLASSES: usize = 4096;

/// Class access flag 0x0010 (JVMS Table 4.1-B: `ACC_FINAL`). A record
/// class must have it set (JVMS §4.7.30); there is no separate on-wire
/// `ACC_RECORD` bit in the 16-bit class access flags.
const ACC_RECORD_CLASS_FLAG: u16 = 0x0010;
const MAX_PERMITTED_SUBCLASS_ENTRIES: usize = 4096;
const MAX_PERMITTED_SUBCLASSES_SHOWN: usize = 32;

/// One `BootstrapMethods` entry (JVMS §4.7.21) with its cp references
/// already resolved to display strings: `handle` is the
/// `CONSTANT_MethodHandle` at `bootstrap_method_ref`, `args` are the
/// static bootstrap arguments in declaration order.
#[derive(Clone, Debug)]
struct BootstrapMethod {
    handle: String,
    args: Vec<String>,
}

/// One `record_component_info` (JVMS §4.7.30) with its cp references
/// resolved: `name` and the raw field `descriptor` (e.g. `"D"`).
#[derive(Clone, Debug)]
struct RecordComponent {
    name: String,
    descriptor: String,
}

/// One `InnerClasses` entry (JVMS §4.7.6) with cp references resolved
/// to dotted class names; `outer`/`inner_name` are `None` for the
/// zero indices (top-level/anonymous).
#[derive(Clone, Debug)]
struct InnerClassEntry {
    inner_index: u16,
    inner: String,
    outer: Option<String>,
    inner_name: Option<String>,
    access: u16,
}

/// Result of `parse_class`: the constant pool, class header, methods,
/// and the class-level attributes read here (BootstrapMethods,
/// PermittedSubclasses, Record, NestHost, NestMembers, InnerClasses).
/// `notes` holds the skip-with-message diagnostics for malformed
/// class attributes.
#[derive(Clone, Debug)]
struct ParsedClass {
    cp: CpPool,
    minor_version: u16,
    major_version: u16,
    access: u16,
    this_class: u16,
    this_name: String,
    super_name: String,
    fields: Vec<FieldInfo>,
    methods: Vec<MethodInfo>,
    class_signature: Option<RenderedClassSignature>,
    bootstrap_methods: Vec<BootstrapMethod>,
    permitted_subclasses: Option<Vec<String>>,
    notes: Vec<String>,
    record_components: Option<Vec<RecordComponent>>,
    nest_host: Option<String>,
    nest_members: Option<Vec<String>>,
    inner_classes: Vec<InnerClassEntry>,
}

fn vti_name(cp: &CpPool, v: &Vti) -> String {
    match v.tag {
        0 => "Top".to_string(),
        1 => "I".to_string(),
        2 => "F".to_string(),
        3 => "D".to_string(),
        4 => "J".to_string(),
        5 => "Null".to_string(),
        6 => "UninitializedThis".to_string(),
        7 => cp
            .class_name(v.payload)
            .unwrap_or_else(|| format!("#{}", v.payload)),
        8 => format!("Uninitialized({})", v.payload),
        t => format!("?tag{t}"),
    }
}

/// Catch type of an exception-table entry: 0 is the `finally` handler,
/// otherwise a cp Class index resolved to its (dotted) class name.
fn catch_type_name(cp: &CpPool, catch_type: u16) -> String {
    if catch_type == 0 {
        "finally".to_string()
    } else {
        cp.class_name(catch_type)
            .unwrap_or_else(|| format!("#{catch_type}"))
    }
}

fn append_insn_comment(ins: &mut Instruction, text: &str) {
    match &mut ins.comment {
        Some(c) if !c.is_empty() => {
            c.push_str("; ");
            c.push_str(text);
        }
        other => *other = Some(format!("; {text}")),
    }
}

fn parse_attributes(
    bytes: &[u8],
    off: &mut usize,
    count: u16,
    cp: &CpPool,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for _ in 0..count {
        let name_idx = rd_u2(bytes, off).ok_or("attr name")?;
        let len = rd_u4(bytes, off).ok_or("attr len")? as usize;
        let data = rd_bytes(bytes, off, len).ok_or("attr data")?.to_vec();
        let name = cp.utf8(name_idx).unwrap_or("").to_string();
        out.push((name, data));
    }
    Ok(out)
}

fn parse_verification_type(data: &[u8], off: &mut usize) -> Result<Vti, String> {
    let tag = rd_u1(data, off).ok_or("truncated verification_type_info")?;
    let payload = match tag {
        0..=6 => 0,
        7 | 8 => rd_u2(data, off).ok_or("truncated verification_type_info")?,
        t => return Err(format!("unknown verification_type_info tag {t}")),
    };
    Ok(Vti { tag, payload })
}

fn parse_vti_list(data: &[u8], off: &mut usize, count: u16) -> Result<Vec<Vti>, String> {
    if count as usize > MAX_VTI_PER_LIST {
        return Err(format!(
            "verification_type_info count {count} exceeds cap {MAX_VTI_PER_LIST}"
        ));
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        out.push(parse_verification_type(data, off)?);
    }
    Ok(out)
}

/// JVMS §4.7.4 StackMapTable: `u2 number_of_entries`, then frames keyed
/// by `frame_type` (0-63 same_frame, 64-127 same_locals_1_stack_item,
/// 247 same_locals_1_stack_item_extended, 248-250 chop_frame,
/// 251 append_frame, 252-254 same_frame_extended, 255 full_frame).
/// `offset_delta` is relative to the previous frame's pc minus 1
/// (the first frame's pc is its delta). Locals state evolves across
/// frames exactly as the verifier's does.
fn parse_stack_map_table(data: &[u8]) -> Result<Vec<StackMapFrame>, String> {
    let mut off = 0usize;
    let count = rd_u2(data, &mut off).ok_or("truncated StackMapTable")?;
    if count as usize > MAX_STACK_MAP_FRAMES {
        return Err(format!(
            "StackMapTable frame count {count} exceeds cap {MAX_STACK_MAP_FRAMES}"
        ));
    }
    let mut frames = Vec::with_capacity(count as usize);
    let mut locals: Vec<Vti> = Vec::new();
    let mut prev_pc: Option<u32> = None;
    for _ in 0..count {
        let frame_type = rd_u1(data, &mut off).ok_or("truncated stack map frame")?;
        let (delta, kind, stack): (u32, &'static str, Vec<Vti>) = match frame_type {
            0..=63 => (frame_type as u32, "same_frame", Vec::new()),
            64..=127 => {
                let item = parse_verification_type(data, &mut off)?;
                (
                    (frame_type - 64) as u32,
                    "same_locals_1_stack_item",
                    vec![item],
                )
            }
            247 => {
                let delta = rd_u2(data, &mut off).ok_or("truncated stack map frame")?;
                let item = parse_verification_type(data, &mut off)?;
                (
                    delta as u32,
                    "same_locals_1_stack_item_extended",
                    vec![item],
                )
            }
            248..=250 => {
                let delta = rd_u2(data, &mut off).ok_or("truncated stack map frame")?;
                let chop = (251 - frame_type) as usize;
                if chop > locals.len() {
                    return Err(format!(
                        "chop_frame removes {chop} locals but only {} are live",
                        locals.len()
                    ));
                }
                locals.truncate(locals.len() - chop);
                (delta as u32, "chop_frame", Vec::new())
            }
            251 => {
                let delta = rd_u2(data, &mut off).ok_or("truncated stack map frame")?;
                let n = rd_u1(data, &mut off).ok_or("truncated stack map frame")?;
                let extra = parse_vti_list(data, &mut off, n as u16)?;
                if locals.len() + extra.len() > MAX_VTI_PER_LIST {
                    return Err("append_frame exceeds locals cap".to_string());
                }
                locals.extend(extra);
                (delta as u32, "append_frame", Vec::new())
            }
            252..=254 => {
                let delta = rd_u2(data, &mut off).ok_or("truncated stack map frame")?;
                (delta as u32, "same_frame_extended", Vec::new())
            }
            255 => {
                let delta = rd_u2(data, &mut off).ok_or("truncated stack map frame")?;
                let n_locals = rd_u2(data, &mut off).ok_or("truncated full_frame")?;
                locals = parse_vti_list(data, &mut off, n_locals)?;
                let n_stack = rd_u2(data, &mut off).ok_or("truncated full_frame")?;
                let stack = parse_vti_list(data, &mut off, n_stack)?;
                (delta as u32, "full_frame", stack)
            }
            t => return Err(format!("unknown stack map frame_type {t}")),
        };
        let pc = match prev_pc {
            None => delta,
            Some(p) => p
                .checked_add(delta)
                .and_then(|p| p.checked_add(1))
                .ok_or("stack map frame offset overflow")?,
        };
        prev_pc = Some(pc);
        frames.push(StackMapFrame {
            pc,
            kind,
            locals: locals.clone(),
            stack,
        });
    }
    Ok(frames)
}

/// JVMS §4.7.12 LineNumberTable: `u2 table_length`, then
/// `(u2 start_pc, u2 line_number)` pairs.
fn parse_line_number_table(data: &[u8]) -> Result<Vec<(u16, u16)>, String> {
    let mut off = 0usize;
    let count = rd_u2(data, &mut off).ok_or("truncated LineNumberTable")?;
    if count as usize > MAX_LINE_NUMBER_ENTRIES {
        return Err(format!(
            "LineNumberTable entry count {count} exceeds cap {MAX_LINE_NUMBER_ENTRIES}"
        ));
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let start_pc = rd_u2(data, &mut off).ok_or("truncated LineNumberTable")?;
        let line = rd_u2(data, &mut off).ok_or("truncated LineNumberTable")?;
        out.push((start_pc, line));
    }
    Ok(out)
}

/// JVMS §4.7.21 BootstrapMethods: `u2 num_bootstrap_methods`, then per
/// entry a `bootstrap_method_ref` (a `CONSTANT_MethodHandle` cp index),
/// `u2 num_bootstrap_method_arguments`, and that many cp indices
/// (String/Integer/Long/Float/Double/Class/MethodHandle/MethodType/
/// Dynamic), kept here as resolved display strings.
fn parse_bootstrap_methods(data: &[u8], cp: &CpPool) -> Result<Vec<BootstrapMethod>, String> {
    let mut off = 0usize;
    let count = rd_u2(data, &mut off).ok_or("truncated BootstrapMethods")?;
    if count as usize > MAX_BOOTSTRAP_METHODS {
        return Err(format!(
            "BootstrapMethods count {count} exceeds cap {MAX_BOOTSTRAP_METHODS}"
        ));
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let ref_idx =
            rd_u2(data, &mut off).ok_or("truncated BootstrapMethods bootstrap_method_ref")?;
        if !matches!(cp.get(ref_idx), Some(Cp::MethodHandle(_, _))) {
            return Err(format!(
                "bootstrap_method_ref #{ref_idx} is not a MethodHandle"
            ));
        }
        let handle = cp.method_handle_str(ref_idx);
        let n_args = rd_u2(data, &mut off).ok_or("truncated BootstrapMethods arguments")?;
        if n_args as usize > MAX_BOOTSTRAP_ARGS {
            return Err(format!(
                "bootstrap argument count {n_args} exceeds cap {MAX_BOOTSTRAP_ARGS}"
            ));
        }
        let mut args = Vec::with_capacity(n_args as usize);
        for _ in 0..n_args {
            let arg_idx = rd_u2(data, &mut off).ok_or("truncated BootstrapMethods argument")?;
            args.push(cp.const_str(arg_idx));
        }
        out.push(BootstrapMethod { handle, args });
    }
    if off != data.len() {
        return Err(format!(
            "trailing {} byte(s) in BootstrapMethods",
            data.len() - off
        ));
    }
    Ok(out)
}

/// JVMS §4.7.31 PermittedSubclasses: `u2 number_of_classes`, then that
/// many `CONSTANT_Class_info` indices, resolved to dotted names. There
/// is no `ACC_SEALED` flag (JVMS Table 4.1-B: 0x0200 is `ACC_INTERFACE`,
/// 0x0400 is `ACC_ABSTRACT`); the attribute's presence is the sealed
/// marker, so it is surfaced whenever present and parseable, whatever
/// the class access flags.
fn parse_permitted_subclasses(data: &[u8], cp: &CpPool) -> Result<Vec<String>, String> {
    let mut off = 0usize;
    let count = rd_u2(data, &mut off).ok_or("truncated PermittedSubclasses")?;
    if count as usize > MAX_PERMITTED_SUBCLASS_ENTRIES {
        return Err(format!(
            "PermittedSubclasses count {count} exceeds cap {MAX_PERMITTED_SUBCLASS_ENTRIES}"
        ));
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let idx = rd_u2(data, &mut off).ok_or("truncated PermittedSubclasses classes")?;
        match cp.class_name(idx) {
            Some(name) => out.push(name),
            None => return Err(format!("permitted subclass #{idx} is not a Class")),
        }
    }
    if off != data.len() {
        return Err(format!(
            "trailing {} byte(s) in PermittedSubclasses",
            data.len() - off
        ));
    }
    Ok(out)
}

/// JVMS §4.7.30 `Record` attribute: `u2 components_count`, then per
/// component a name index, a descriptor index and a nested
/// `attributes` table (skipped here, bounds-checked by
/// `parse_attributes`).
fn parse_record_attribute(data: &[u8], cp: &CpPool) -> Result<Vec<RecordComponent>, String> {
    let mut off = 0usize;
    let count = rd_u2(data, &mut off).ok_or("truncated Record components_count")?;
    if count as usize > MAX_RECORD_COMPONENTS {
        return Err(format!(
            "Record component count {count} exceeds cap {MAX_RECORD_COMPONENTS}"
        ));
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let name_idx = rd_u2(data, &mut off).ok_or("truncated Record component name")?;
        let desc_idx = rd_u2(data, &mut off).ok_or("truncated Record component descriptor")?;
        let name = cp
            .utf8(name_idx)
            .ok_or_else(|| format!("record component name #{name_idx} is not a Utf8 entry"))?
            .to_string();
        let descriptor = cp
            .utf8(desc_idx)
            .ok_or_else(|| format!("record component descriptor #{desc_idx} is not a Utf8 entry"))?
            .to_string();
        let attr_count = rd_u2(data, &mut off).ok_or("truncated Record component attributes")?;
        parse_attributes(data, &mut off, attr_count, cp)
            .map_err(|e| format!("record component attributes: {e}"))?;
        out.push(RecordComponent { name, descriptor });
    }
    if off != data.len() {
        return Err(format!(
            "trailing {} byte(s) in Record attribute",
            data.len() - off
        ));
    }
    Ok(out)
}

/// JVMS §4.7.28 `NestHost`: fixed-length body holding one
/// `host_class_index` (a `CONSTANT_Class_info` cp index).
fn parse_nest_host_attribute(data: &[u8], cp: &CpPool) -> Result<String, String> {
    if data.len() != 2 {
        return Err(format!("NestHost attribute_length {} != 2", data.len()));
    }
    let mut off = 0usize;
    let host_idx = rd_u2(data, &mut off).ok_or("truncated NestHost host_class_index")?;
    cp.class_name(host_idx)
        .ok_or_else(|| format!("NestHost host_class_index #{host_idx} is not a Class entry"))
}

/// JVMS §4.7.29 `NestMembers`: `u2 number_of_classes`, then that many
/// `CONSTANT_Class_info` cp indices.
fn parse_nest_members_attribute(data: &[u8], cp: &CpPool) -> Result<Vec<String>, String> {
    let mut off = 0usize;
    let count = rd_u2(data, &mut off).ok_or("truncated NestMembers number_of_classes")?;
    if count as usize > MAX_NEST_MEMBERS {
        return Err(format!(
            "NestMembers class count {count} exceeds cap {MAX_NEST_MEMBERS}"
        ));
    }
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let idx = rd_u2(data, &mut off).ok_or("truncated NestMembers classes")?;
        out.push(
            cp.class_name(idx)
                .ok_or_else(|| format!("NestMembers classes[{i}] #{idx} is not a Class entry"))?,
        );
    }
    if off != data.len() {
        return Err(format!(
            "trailing {} byte(s) in NestMembers attribute",
            data.len() - off
        ));
    }
    Ok(out)
}

/// JVMS §4.7.6 `InnerClasses`: `u2 number_of_classes`, then per entry
/// `inner_class_info_index`, `outer_class_info_index` (0 if none),
/// `inner_name_index` (0 if anonymous) and
/// `inner_class_access_flags`.
fn parse_inner_classes_attribute(data: &[u8], cp: &CpPool) -> Result<Vec<InnerClassEntry>, String> {
    let mut off = 0usize;
    let count = rd_u2(data, &mut off).ok_or("truncated InnerClasses number_of_classes")?;
    if count as usize > MAX_INNER_CLASSES {
        return Err(format!(
            "InnerClasses entry count {count} exceeds cap {MAX_INNER_CLASSES}"
        ));
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let inner_idx =
            rd_u2(data, &mut off).ok_or("truncated InnerClasses inner_class_info_index")?;
        let outer_idx =
            rd_u2(data, &mut off).ok_or("truncated InnerClasses outer_class_info_index")?;
        let name_idx = rd_u2(data, &mut off).ok_or("truncated InnerClasses inner_name_index")?;
        let access =
            rd_u2(data, &mut off).ok_or("truncated InnerClasses inner_class_access_flags")?;
        let inner = cp.class_name(inner_idx).ok_or_else(|| {
            format!("InnerClasses inner_class_info_index #{inner_idx} is not a Class entry")
        })?;
        let outer = if outer_idx == 0 {
            None
        } else {
            Some(cp.class_name(outer_idx).ok_or_else(|| {
                format!("InnerClasses outer_class_info_index #{outer_idx} is not a Class entry")
            })?)
        };
        let inner_name = if name_idx == 0 {
            None
        } else {
            Some(
                cp.utf8(name_idx)
                    .ok_or_else(|| {
                        format!("InnerClasses inner_name_index #{name_idx} is not a Utf8 entry")
                    })?
                    .to_string(),
            )
        };
        out.push(InnerClassEntry {
            inner_index: inner_idx,
            inner,
            outer,
            inner_name,
            access,
        });
    }
    if off != data.len() {
        return Err(format!(
            "trailing {} byte(s) in InnerClasses attribute",
            data.len() - off
        ));
    }
    Ok(out)
}

const MAX_SIGNATURE_LEN: usize = 64 * 1024;
const MAX_SIGNATURE_DEPTH: usize = 64;

/// JVMS §4.7.9 `Signature` attribute: fixed body holding one
/// `signature_index` (a `CONSTANT_Utf8_info` cp index).
fn parse_signature_attribute(data: &[u8], cp: &CpPool) -> Result<String, String> {
    if data.len() != 2 {
        return Err(format!("Signature attribute_length {} != 2", data.len()));
    }
    let mut off = 0usize;
    let idx = rd_u2(data, &mut off).ok_or("truncated Signature signature_index")?;
    cp.utf8(idx)
        .map(str::to_string)
        .ok_or_else(|| format!("Signature signature_index #{idx} is not a Utf8 entry"))
}

struct SigParser {
    chars: Vec<char>,
    pos: usize,
}

impl SigParser {
    fn new(sig: &str) -> Result<Self, String> {
        if sig.is_empty() {
            return Err("empty signature".into());
        }
        if sig.len() > MAX_SIGNATURE_LEN {
            return Err(format!(
                "signature length {} exceeds cap {MAX_SIGNATURE_LEN}",
                sig.len()
            ));
        }
        Ok(Self {
            chars: sig.chars().collect(),
            pos: 0,
        })
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        match self.next() {
            Some(got) if got == c => Ok(()),
            Some(got) => Err(format!(
                "expected '{c}' at offset {}, found '{got}'",
                self.pos - 1
            )),
            None => Err(format!("expected '{c}', reached end of signature")),
        }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.chars.len()
    }

    fn ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if matches!(
                c,
                ';' | '.' | '[' | '/' | '<' | '>' | ':' | '(' | ')' | '^' | '*' | '+' | '-' | '?'
            ) || c.is_whitespace()
            {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        Ok(self.chars[start..self.pos].iter().collect())
    }

    fn parse_type_parameters(&mut self, depth: usize) -> Result<Vec<TypeParameter>, String> {
        if depth > MAX_SIGNATURE_DEPTH {
            return Err(format!(
                "signature nesting exceeds cap {MAX_SIGNATURE_DEPTH}"
            ));
        }
        self.expect('<')?;
        let mut params = Vec::new();
        while self.peek() != Some('>') {
            if self.at_end() {
                return Err("unterminated type parameter list".into());
            }
            let name = self.ident()?;
            self.expect(':')?;
            let mut bounds = Vec::new();
            if matches!(self.peek(), Some('L' | 'T' | '[')) {
                bounds.push(self.parse_reference_type_signature(depth + 1)?);
            }
            while self.eat(':') {
                bounds.push(self.parse_reference_type_signature(depth + 1)?);
            }
            params.push(TypeParameter { name, bounds });
        }
        if params.is_empty() {
            return Err("empty type parameter list".into());
        }
        self.expect('>')?;
        Ok(params)
    }

    fn parse_type_arguments(&mut self, depth: usize) -> Result<String, String> {
        if depth > MAX_SIGNATURE_DEPTH {
            return Err(format!(
                "signature nesting exceeds cap {MAX_SIGNATURE_DEPTH}"
            ));
        }
        self.expect('<')?;
        let mut args = Vec::new();
        while self.peek() != Some('>') {
            if self.at_end() {
                return Err("unterminated type arguments".into());
            }
            match self.peek() {
                Some('*') => {
                    self.pos += 1;
                    args.push("?".to_string());
                }
                Some('+') => {
                    self.pos += 1;
                    let ty = self.parse_reference_type_signature(depth + 1)?;
                    args.push(format!("? extends {ty}"));
                }
                Some('-') => {
                    self.pos += 1;
                    let ty = self.parse_reference_type_signature(depth + 1)?;
                    args.push(format!("? super {ty}"));
                }
                Some(_) => args.push(self.parse_reference_type_signature(depth + 1)?),
                None => return Err("unterminated type argument".into()),
            }
        }
        if args.is_empty() {
            return Err("empty type arguments".into());
        }
        self.expect('>')?;
        Ok(format!("<{}>", args.join(", ")))
    }

    /// Parses the body after the leading `L` of a `ClassTypeSignature`.
    fn parse_class_type_signature(&mut self, depth: usize) -> Result<String, String> {
        if depth > MAX_SIGNATURE_DEPTH {
            return Err(format!(
                "signature nesting exceeds cap {MAX_SIGNATURE_DEPTH}"
            ));
        }
        let mut name = self.ident()?;
        while self.eat('/') {
            name.push('.');
            name.push_str(&self.ident()?);
        }
        if self.peek() == Some('<') {
            name.push_str(&self.parse_type_arguments(depth + 1)?);
        }
        while self.eat('.') {
            name.push('.');
            name.push_str(&self.ident()?);
            if self.peek() == Some('<') {
                name.push_str(&self.parse_type_arguments(depth + 1)?);
            }
        }
        self.expect(';')?;
        Ok(name)
    }

    fn parse_class_type_signature_source(&mut self, depth: usize) -> Result<String, String> {
        if self.peek() != Some('L') {
            return Err(format!(
                "expected class type signature at offset {}",
                self.pos
            ));
        }
        self.pos += 1;
        self.parse_class_type_signature(depth)
    }

    fn parse_reference_type_signature(&mut self, depth: usize) -> Result<String, String> {
        if depth > MAX_SIGNATURE_DEPTH {
            return Err(format!(
                "signature nesting exceeds cap {MAX_SIGNATURE_DEPTH}"
            ));
        }
        match self.peek() {
            Some('L') => {
                self.pos += 1;
                self.parse_class_type_signature(depth)
            }
            Some('T') => {
                self.pos += 1;
                let name = self.ident()?;
                self.expect(';')?;
                Ok(name)
            }
            Some('[') => {
                self.pos += 1;
                let inner = self.parse_java_type_signature(depth + 1)?;
                Ok(format!("{inner}[]"))
            }
            Some(c) => Err(format!(
                "expected reference type signature at offset {}, found '{c}'",
                self.pos
            )),
            None => Err("expected reference type signature, reached end".into()),
        }
    }

    fn parse_java_type_signature(&mut self, depth: usize) -> Result<String, String> {
        if depth > MAX_SIGNATURE_DEPTH {
            return Err(format!(
                "signature nesting exceeds cap {MAX_SIGNATURE_DEPTH}"
            ));
        }
        let base = match self.peek() {
            Some('B') => Some("byte"),
            Some('C') => Some("char"),
            Some('D') => Some("double"),
            Some('F') => Some("float"),
            Some('I') => Some("int"),
            Some('J') => Some("long"),
            Some('S') => Some("short"),
            Some('Z') => Some("boolean"),
            _ => None,
        };
        if let Some(base) = base {
            self.pos += 1;
            return Ok(base.to_string());
        }
        match self.peek() {
            Some('L' | 'T' | '[') => self.parse_reference_type_signature(depth),
            Some(c) => Err(format!(
                "expected type signature at offset {}, found '{c}'",
                self.pos
            )),
            None => Err("expected type signature, reached end".into()),
        }
    }
}

fn parse_method_signature(sig: &str) -> Result<RenderedMethodSignature, String> {
    let mut p = SigParser::new(sig)?;
    let type_params = if p.peek() == Some('<') {
        p.parse_type_parameters(0)?
    } else {
        Vec::new()
    };
    p.expect('(')?;
    let mut params = Vec::new();
    while p.peek() != Some(')') {
        if p.at_end() {
            return Err("unterminated method parameter list".into());
        }
        params.push(p.parse_java_type_signature(0)?);
    }
    p.expect(')')?;
    let result = if p.peek() == Some('V') {
        p.pos += 1;
        "void".to_string()
    } else {
        p.parse_java_type_signature(0)?
    };
    let mut throws = Vec::new();
    while p.eat('^') {
        match p.peek() {
            Some('L') => throws.push(p.parse_class_type_signature_source(0)?),
            Some('T') => {
                p.pos += 1;
                throws.push(p.ident()?);
                p.expect(';')?;
            }
            Some(c) => {
                return Err(format!(
                    "expected throws type signature at offset {}, found '{c}'",
                    p.pos
                ));
            }
            None => return Err("unterminated throws signature".into()),
        }
    }
    if !p.at_end() {
        return Err(format!(
            "trailing characters in method signature at offset {}",
            p.pos
        ));
    }
    Ok(RenderedMethodSignature {
        type_params,
        params,
        result,
        throws,
    })
}

fn parse_field_signature(sig: &str) -> Result<String, String> {
    let mut p = SigParser::new(sig)?;
    let ty = p.parse_reference_type_signature(0)?;
    if !p.at_end() {
        return Err(format!(
            "trailing characters in field signature at offset {}",
            p.pos
        ));
    }
    Ok(ty)
}

fn parse_class_signature(sig: &str) -> Result<RenderedClassSignature, String> {
    let mut p = SigParser::new(sig)?;
    let type_params = if p.peek() == Some('<') {
        p.parse_type_parameters(0)?
    } else {
        Vec::new()
    };
    let superclass = p.parse_class_type_signature_source(0)?;
    let mut interfaces = Vec::new();
    while !p.at_end() {
        interfaces.push(p.parse_class_type_signature_source(0)?);
    }
    Ok(RenderedClassSignature {
        type_params,
        superclass,
        interfaces,
    })
}

fn render_type_parameters(params: &[TypeParameter]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let rendered: Vec<String> = params
        .iter()
        .map(|p| {
            let bounds: Vec<&str> = p
                .bounds
                .iter()
                .map(String::as_str)
                .filter(|b| *b != "java.lang.Object")
                .collect();
            if bounds.is_empty() {
                p.name.clone()
            } else {
                format!("{} extends {}", p.name, bounds.join(" & "))
            }
        })
        .collect();
    format!("<{}>", rendered.join(", "))
}

fn render_class_signature_tail(sig: &RenderedClassSignature) -> String {
    let mut out = format!(
        "{} extends {}",
        render_type_parameters(&sig.type_params),
        sig.superclass
    );
    if !sig.interfaces.is_empty() {
        out.push_str(" implements ");
        out.push_str(&sig.interfaces.join(", "));
    }
    out
}

/// Decoded `inner_class_access_flags` (JVMS §4.7.6, Table 4.7.6-A);
/// no visibility bit means package-private.
fn inner_class_access_flags(acc: u16) -> String {
    let mut v = Vec::new();
    if acc & 0x0001 != 0 {
        v.push("public");
    }
    if acc & 0x0002 != 0 {
        v.push("private");
    }
    if acc & 0x0004 != 0 {
        v.push("protected");
    }
    if acc & 0x0008 != 0 {
        v.push("static");
    }
    if acc & 0x0010 != 0 {
        v.push("final");
    }
    if acc & 0x0200 != 0 {
        v.push("interface");
    }
    if acc & 0x0400 != 0 {
        v.push("abstract");
    }
    if acc & 0x1000 != 0 {
        v.push("synthetic");
    }
    if acc & 0x2000 != 0 {
        v.push("annotation");
    }
    if acc & 0x4000 != 0 {
        v.push("enum");
    }
    if acc & 0x8000 != 0 {
        v.push("mandated");
    }
    if v.is_empty() {
        "package-private".to_string()
    } else {
        v.join(" ")
    }
}

/// Human type name for one field descriptor, e.g. `D` -> `double`,
/// `Ljava/lang/String;` -> `java.lang.String`.
fn descriptor_type_name(descriptor: &str) -> String {
    read_type(&mut descriptor.chars().peekable())
}

/// Guessed field size for `LocalType` offsets: the JVM mandates no
/// object field layout, so offsets are a sequential packed layout by
/// natural primitive size, references guessed at 8 bytes.
fn descriptor_size_guess(descriptor: &str) -> usize {
    match descriptor.chars().next() {
        Some('B' | 'Z') => 1,
        Some('C' | 'S') => 2,
        Some('I' | 'F') => 4,
        Some('J' | 'D') => 8,
        _ => 8,
    }
}

/// `LocalType` for a record class: fields in component order with
/// sequential packed offsets (see `descriptor_size_guess`).
fn record_local_type(class_name: &str, components: &[RecordComponent]) -> LocalType {
    let mut fields = Vec::with_capacity(components.len());
    let mut offset = 0usize;
    for c in components {
        fields.push((descriptor_type_name(&c.descriptor), c.name.clone(), offset));
        offset += descriptor_size_guess(&c.descriptor);
    }
    LocalType {
        name: class_name.to_string(),
        size: offset,
        fields,
    }
}

fn parse_code_attr(data: &[u8], cp: &CpPool) -> Option<CodeAttr> {
    let mut off = 0usize;
    let max_stack = rd_u2(data, &mut off)?;
    let max_locals = rd_u2(data, &mut off)?;
    let code_len = rd_u4(data, &mut off)? as usize;
    let code = rd_bytes(data, &mut off, code_len)?.to_vec();
    let et_len = rd_u2(data, &mut off)? as usize;
    let mut exception_table = Vec::new();
    for _ in 0..et_len {
        let s = rd_u2(data, &mut off)?;
        let e = rd_u2(data, &mut off)?;
        let h = rd_u2(data, &mut off)?;
        let c = rd_u2(data, &mut off)?;
        exception_table.push((s, e, h, c));
    }
    let mut line_numbers = Vec::new();
    let mut stack_maps = Vec::new();
    let mut attr_notes = Vec::new();
    // Nested attributes of Code (JVMS §4.7.3): LineNumberTable,
    // StackMapTable and others; unrecognised ones are skipped.
    match rd_u2(data, &mut off) {
        None => attr_notes.push("Code attribute truncated before nested attributes".into()),
        Some(attr_count) => {
            for _ in 0..attr_count {
                let Some(name_idx) = rd_u2(data, &mut off) else {
                    attr_notes.push("truncated Code sub-attribute header".into());
                    break;
                };
                let Some(len) = rd_u4(data, &mut off).map(|v| v as usize) else {
                    attr_notes.push("truncated Code sub-attribute header".into());
                    break;
                };
                let Some(sub) = rd_bytes(data, &mut off, len) else {
                    attr_notes.push("truncated Code sub-attribute body".into());
                    break;
                };
                let sub = sub.to_vec();
                match cp.utf8(name_idx).unwrap_or("") {
                    "LineNumberTable" => match parse_line_number_table(&sub) {
                        Ok(v) => line_numbers = v,
                        Err(e) => {
                            attr_notes.push(format!("skipped malformed LineNumberTable: {e}"))
                        }
                    },
                    "StackMapTable" => match parse_stack_map_table(&sub) {
                        Ok(v) => stack_maps = v,
                        Err(e) => attr_notes.push(format!("skipped malformed StackMapTable: {e}")),
                    },
                    _ => {}
                }
            }
        }
    }
    Some(CodeAttr {
        max_stack,
        max_locals,
        code,
        exception_table,
        line_numbers,
        stack_maps,
        attr_notes,
    })
}

fn parse_class(bytes: &[u8]) -> Result<ParsedClass, String> {
    let mut off = 0usize;
    let magic = rd_u4(bytes, &mut off).ok_or("short class")?;
    if magic != 0xCAFEBABE {
        return Err("not a Java class file".into());
    }
    let minor_version = rd_u2(bytes, &mut off).ok_or("version")?;
    let major_version = rd_u2(bytes, &mut off).ok_or("version")?;
    // Newest accepted class-file version: 69 (Java 25). Minor 65535
    // (0xFFFF) is a preview feature and is accepted like any other
    // minor. No JVM opcode has been added since invokedynamic
    // (Java 7, JVMS opcode table ends at jsr_w), so newer class
    // files differ only in attributes/bootstrap behaviour this
    // loader already reads.
    const MAX_MAJOR_VERSION: u16 = 69;
    if major_version > MAX_MAJOR_VERSION {
        return Err(format!(
            "unsupported class file version {major_version}.{minor_version}: \
             newest supported is {MAX_MAJOR_VERSION} (Java 25)"
        ));
    }
    let cp_count = rd_u2(bytes, &mut off).ok_or("cp count")?;
    let cp = parse_cp(bytes, &mut off, cp_count)?;
    let access = rd_u2(bytes, &mut off).ok_or("access")?;
    let this_class = rd_u2(bytes, &mut off).ok_or("this_class")?;
    let super_class = rd_u2(bytes, &mut off).ok_or("super_class")?;
    let this_name = cp
        .class_name(this_class)
        .unwrap_or_else(|| "UnknownClass".to_string());
    let super_name = cp
        .class_name(super_class)
        .unwrap_or_else(|| "java.lang.Object".to_string());
    let iface_count = rd_u2(bytes, &mut off).ok_or("iface count")? as usize;
    for _ in 0..iface_count {
        let _ = rd_u2(bytes, &mut off).ok_or("iface")?;
    }
    let field_count = rd_u2(bytes, &mut off).ok_or("field count")?;
    let mut fields = Vec::new();
    for _ in 0..field_count {
        let _access = rd_u2(bytes, &mut off).ok_or("f acc")?;
        let name_idx = rd_u2(bytes, &mut off).ok_or("f name")?;
        let _desc_idx = rd_u2(bytes, &mut off).ok_or("f desc")?;
        let ac = rd_u2(bytes, &mut off).ok_or("f attr count")?;
        let attrs = parse_attributes(bytes, &mut off, ac, &cp)?;
        let name = cp.utf8(name_idx).unwrap_or("?").to_string();
        let mut signature = None;
        let mut signature_note = None;
        for (an, data) in &attrs {
            if an == "Signature" {
                match parse_signature_attribute(data, &cp)
                    .and_then(|raw| parse_field_signature(&raw))
                {
                    Ok(rendered) => signature = Some(rendered),
                    Err(e) => signature_note = Some(format!("skipped malformed Signature: {e}")),
                }
                break;
            }
        }
        fields.push(FieldInfo {
            name,
            signature,
            signature_note,
        });
    }
    let method_count = rd_u2(bytes, &mut off).ok_or("method count")?;
    let mut methods = Vec::new();
    for _ in 0..method_count {
        let access = rd_u2(bytes, &mut off).ok_or("m acc")?;
        let name_idx = rd_u2(bytes, &mut off).ok_or("m name")?;
        let desc_idx = rd_u2(bytes, &mut off).ok_or("m desc")?;
        let ac = rd_u2(bytes, &mut off).ok_or("m attr count")?;
        let attrs = parse_attributes(bytes, &mut off, ac, &cp)?;
        let name = cp.utf8(name_idx).unwrap_or("?").to_string();
        let desc = cp.utf8(desc_idx).unwrap_or("()V").to_string();
        let mut code = None;
        let mut signature = None;
        let mut signature_note = None;
        for (an, data) in &attrs {
            if an == "Code" && code.is_none() {
                code = parse_code_attr(data, &cp);
            } else if an == "Signature" && signature.is_none() && signature_note.is_none() {
                match parse_signature_attribute(data, &cp)
                    .and_then(|raw| parse_method_signature(&raw))
                {
                    Ok(rendered) => signature = Some(rendered),
                    Err(e) => signature_note = Some(format!("skipped malformed Signature: {e}")),
                }
            }
        }
        methods.push(MethodInfo {
            access,
            name,
            desc,
            signature,
            signature_note,
            code,
        });
    }
    // Class attributes (JVMS §4.7); BootstrapMethods,
    // PermittedSubclasses, Record, NestHost, NestMembers and
    // InnerClasses are the ones read here, in any order (the constant
    // pool is already built). A trailing attributes_count always
    // follows the methods in a well-formed class, but tolerate its
    // absence in truncated fixtures.
    let mut bootstrap_methods = Vec::new();
    let mut permitted_subclasses = None;
    let mut class_attr_notes = Vec::new();
    let mut record_components = None;
    let mut nest_host = None;
    let mut nest_members = None;
    let mut inner_classes = Vec::new();
    let mut class_signature = None;
    if off < bytes.len() {
        match rd_u2(bytes, &mut off) {
            Some(attr_count) => match parse_attributes(bytes, &mut off, attr_count, &cp) {
                Ok(class_attrs) => {
                    for (an, data) in &class_attrs {
                        if an == "Signature" && class_signature.is_none() {
                            match parse_signature_attribute(data, &cp)
                                .and_then(|raw| parse_class_signature(&raw))
                            {
                                Ok(v) => class_signature = Some(v),
                                Err(e) => class_attr_notes
                                    .push(format!("skipped malformed Signature: {e}")),
                            }
                        } else if an == "BootstrapMethods" {
                            match parse_bootstrap_methods(data, &cp) {
                                Ok(v) => bootstrap_methods = v,
                                Err(e) => class_attr_notes
                                    .push(format!("skipped malformed BootstrapMethods: {e}")),
                            }
                        } else if an == "PermittedSubclasses" {
                            // Surfaced whenever present and parseable,
                            // regardless of the class access flags: its
                            // presence, not a flag, marks the class sealed.
                            match parse_permitted_subclasses(data, &cp) {
                                Ok(v) => permitted_subclasses = Some(v),
                                Err(e) => class_attr_notes
                                    .push(format!("skipped malformed PermittedSubclasses: {e}")),
                            }
                        } else if an == "Record" || an == "RecordComponents" {
                            match parse_record_attribute(data, &cp) {
                                Ok(v) => record_components = Some(v),
                                Err(e) => {
                                    class_attr_notes.push(format!("skipped malformed Record: {e}"))
                                }
                            }
                        } else if an == "NestHost" {
                            match parse_nest_host_attribute(data, &cp) {
                                Ok(v) => nest_host = Some(v),
                                Err(e) => class_attr_notes
                                    .push(format!("skipped malformed NestHost: {e}")),
                            }
                        } else if an == "NestMembers" {
                            match parse_nest_members_attribute(data, &cp) {
                                Ok(v) => nest_members = Some(v),
                                Err(e) => class_attr_notes
                                    .push(format!("skipped malformed NestMembers: {e}")),
                            }
                        } else if an == "InnerClasses" {
                            match parse_inner_classes_attribute(data, &cp) {
                                Ok(v) => inner_classes = v,
                                Err(e) => class_attr_notes
                                    .push(format!("skipped malformed InnerClasses: {e}")),
                            }
                        }
                    }
                }
                Err(e) => class_attr_notes.push(format!("skipped malformed class attributes: {e}")),
            },
            None => {
                class_attr_notes.push("skipped malformed class attributes: truncated count".into())
            }
        }
    }
    if record_components.is_some() && access & ACC_RECORD_CLASS_FLAG == 0 {
        class_attr_notes
            .push("Record attribute present but ACC_RECORD/ACC_FINAL (0x0010) clear".into());
    }
    if nest_host.is_some() && nest_members.is_some() {
        class_attr_notes.push("both NestHost and NestMembers attributes present".into());
    }
    Ok(ParsedClass {
        cp,
        minor_version,
        major_version,
        access,
        this_class,
        this_name,
        super_name,
        fields,
        methods,
        class_signature,
        bootstrap_methods,
        permitted_subclasses,
        notes: class_attr_notes,
        record_components,
        nest_host,
        nest_members,
        inner_classes,
    })
}

fn access_flags(acc: u16) -> String {
    let mut v = Vec::new();
    if acc & 0x0001 != 0 {
        v.push("public");
    }
    if acc & 0x0002 != 0 {
        v.push("private");
    }
    if acc & 0x0004 != 0 {
        v.push("protected");
    }
    if acc & 0x0008 != 0 {
        v.push("static");
    }
    if acc & 0x0010 != 0 {
        v.push("final");
    }
    if acc & 0x0020 != 0 {
        v.push("synchronized");
    }
    if acc & 0x0040 != 0 {
        v.push("bridge");
    }
    if acc & 0x0080 != 0 {
        v.push("varargs");
    }
    if acc & 0x0100 != 0 {
        v.push("native");
    }
    if acc & 0x0400 != 0 {
        v.push("abstract");
    }
    if acc & 0x0800 != 0 {
        v.push("strictfp");
    }
    if acc & 0x1000 != 0 {
        v.push("synthetic");
    }
    v.join(" ")
}

fn describe_method(desc: &str) -> (Vec<String>, String) {
    // very small descriptor parser
    let mut chars = desc.chars().peekable();
    let mut args = Vec::new();
    if chars.peek() == Some(&'(') {
        chars.next();
    }
    while let Some(&c) = chars.peek() {
        if c == ')' {
            chars.next();
            break;
        }
        args.push(read_type(&mut chars));
    }
    let ret = read_type(&mut chars);
    (args, ret)
}

fn read_type<I: Iterator<Item = char>>(chars: &mut std::iter::Peekable<I>) -> String {
    match chars.next() {
        Some('B') => "byte".into(),
        Some('C') => "char".into(),
        Some('D') => "double".into(),
        Some('F') => "float".into(),
        Some('I') => "int".into(),
        Some('J') => "long".into(),
        Some('S') => "short".into(),
        Some('Z') => "boolean".into(),
        Some('V') => "void".into(),
        Some('L') => {
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                chars.next();
                if c == ';' {
                    break;
                }
                name.push(if c == '/' { '.' } else { c });
            }
            name
        }
        Some('[') => {
            let inner = read_type(chars);
            format!("{inner}[]")
        }
        Some(c) => c.to_string(),
        None => "void".into(),
    }
}

fn method_signature(
    name: &str,
    desc: &str,
    access: u16,
    class_name: &str,
    generic: Option<&RenderedMethodSignature>,
) -> String {
    let (desc_args, desc_ret) = describe_method(desc);
    let flags = access_flags(access);
    let param_types: &[String] = match generic {
        Some(g) if g.params.len() == desc_args.len() => &g.params,
        _ => &desc_args,
    };
    let mut params = Vec::new();
    for (arg_i, a) in param_types.iter().enumerate() {
        let pname = format!("arg{arg_i}");
        params.push(format!("{a} {pname}"));
    }
    let head = if flags.is_empty() {
        String::new()
    } else {
        format!("{flags} ")
    };
    let type_params = generic
        .map(|g| render_type_parameters(&g.type_params))
        .unwrap_or_default();
    let type_params = if type_params.is_empty() {
        String::new()
    } else {
        format!("{type_params} ")
    };
    let disp_name = if name == "<init>" {
        class_name
            .rsplit('.')
            .next()
            .unwrap_or(class_name)
            .to_string()
    } else {
        name.to_string()
    };
    let ret = generic.map_or(desc_ret.as_str(), |g| g.result.as_str());
    let ret_disp = if name == "<init>" {
        String::new()
    } else {
        format!("{ret} ")
    };
    let throws = match generic {
        Some(g) if !g.throws.is_empty() => format!(" throws {}", g.throws.join(", ")),
        _ => String::new(),
    };
    format!(
        "{head}{type_params}{ret_disp}{disp_name}({}){throws}",
        params.join(", ")
    )
}

/// The `#index` first operand of a cp-referencing instruction, e.g.
/// `#20` or `#20, 3` as decoded by the JVM sweep.
fn insn_cp_index(ins: &Instruction) -> Option<u16> {
    ins.operands
        .trim()
        .trim_start_matches('#')
        .split(|c: char| c == ',' || c.is_whitespace())
        .next()
        .and_then(|s| s.parse::<u16>().ok())
}

fn annotate_insn(ins: &mut Instruction, cp: &CpPool) {
    let m = ins.mnemonic.as_str();
    let needs_cp = matches!(
        m,
        "ldc"
            | "ldc_w"
            | "ldc2_w"
            | "getstatic"
            | "putstatic"
            | "getfield"
            | "putfield"
            | "invokevirtual"
            | "invokespecial"
            | "invokestatic"
            | "invokeinterface"
            | "invokedynamic"
            | "new"
            | "anewarray"
            | "checkcast"
            | "instanceof"
            | "multianewarray"
    );
    if !needs_cp {
        return;
    }
    let Some(idx) = insn_cp_index(ins) else {
        return;
    };
    let resolved = match m {
        "ldc" | "ldc_w" | "ldc2_w" => cp.const_str(idx),
        "getstatic" | "putstatic" | "getfield" | "putfield" | "invokevirtual" | "invokespecial"
        | "invokestatic" | "invokeinterface" => {
            if let Some((c, n, d)) = cp.member_ref(idx) {
                format!("{c}.{n}:{d}")
            } else {
                cp.const_str(idx)
            }
        }
        "new" | "anewarray" | "checkcast" | "instanceof" => {
            cp.class_name(idx).unwrap_or_else(|| cp.const_str(idx))
        }
        "invokedynamic" => cp.const_str(idx),
        "multianewarray" => {
            let cls = cp.class_name(idx).unwrap_or_else(|| cp.const_str(idx));
            let dims = ins.operands.split(',').nth(1).unwrap_or("").trim();
            format!("{cls}, dims={dims}")
        }
        _ => cp.const_str(idx),
    };
    ins.comment = Some(format!("; {resolved}"));
    // keep operand readable too
    if matches!(m, "invokeinterface" | "multianewarray") {
        let tail = ins
            .operands
            .split_once(',')
            .map(|x| x.1)
            .unwrap_or("")
            .trim();
        if tail.is_empty() {
            ins.operands = format!("#{} ({})", idx, resolved);
        } else {
            ins.operands = format!("#{} {tail} ({resolved})", idx);
        }
    } else {
        ins.operands = format!("#{} ({})", idx, resolved);
    }
}

fn lift_pseudocode(
    class_name: &str,
    m: &MethodInfo,
    cp: &CpPool,
    insns: &[Instruction],
    bootstrap_methods: &[BootstrapMethod],
) -> Vec<PseudoLine> {
    let base = insns.first().map(|i| i.addr).unwrap_or(0);
    let mut lines: Vec<PseudoLine> = Vec::new();
    let sig = method_signature(&m.name, &m.desc, m.access, class_name, m.signature.as_ref());
    lines.push(PseudoLine::new(0, sig, None));
    lines.push(PseudoLine::new(0, "{".to_string(), None));
    let Some(code) = &m.code else {
        lines.push(PseudoLine::new(
            1,
            "// no Code attribute (native or abstract)".to_string(),
            None,
        ));
        lines.push(PseudoLine::new(0, "}".to_string(), None));
        return lines;
    };
    lines.push(PseudoLine::new(
        1,
        format!(
            "// max_stack={} max_locals={} code_len={}",
            code.max_stack,
            code.max_locals,
            code.code.len()
        ),
        None,
    ));

    // collect branch targets
    let mut targets: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for ins in insns {
        if let Some(t) = ins.target {
            targets.insert(t);
        }
        if ins.mnemonic == "tableswitch" || ins.mnemonic == "lookupswitch" {
            // parse targets from operands text "..., N:0x..."
            for part in ins.operands.split(',') {
                if let Some(pos) = part.rfind(":0x") {
                    if let Ok(v) = u64::from_str_radix(part[pos + 3..].trim(), 16) {
                        targets.insert(v);
                    }
                } else if let Some(pos) = part.find("default=0x")
                    && let Ok(v) = u64::from_str_radix(part[pos + 10..].trim(), 16)
                {
                    targets.insert(v);
                }
            }
        }
    }
    for (_s, _e, h, _c) in &code.exception_table {
        targets.insert(base + *h as u64);
    }

    let mut stack: Vec<String> = Vec::new();
    let mut tmp_idx: usize = 0;
    let new_tmp = |tmp_idx: &mut usize| -> String {
        let n = format!("t{}", *tmp_idx);
        *tmp_idx += 1;
        n
    };
    let is_static = m.access & 0x0008 != 0;
    let (args, _ret) = describe_method(&m.desc);

    let local_name = |n: i64| -> String {
        if !is_static && n == 0 {
            return "this".to_string();
        }
        let mut slot = if is_static { 0i64 } else { 1i64 };
        for (arg_i, a) in args.iter().enumerate() {
            if slot == n {
                return format!("arg{arg_i}");
            }
            slot += if a == "long" || a == "double" { 2 } else { 1 };
        }
        format!("local{n}")
    };

    let flush_stack = |stack: &mut Vec<String>, lines: &mut Vec<PseudoLine>, addr: u64| {
        if !stack.is_empty() {
            let s = stack.join(", ");
            lines.push(PseudoLine::new(1, format!("// stack: {s}"), Some(addr)));
            stack.clear();
        }
    };

    for ins in insns {
        if targets.contains(&ins.addr) {
            flush_stack(&mut stack, &mut lines, ins.addr);
            lines.push(PseudoLine::new(
                0,
                format!("label_{:x}:", ins.addr),
                Some(ins.addr),
            ));
        }
        let mnem = ins.mnemonic.as_str();
        let op = ins.operands.as_str();
        let a = ins.addr;
        match mnem {
            "nop" => {}
            "aconst_null" => stack.push("null".into()),
            "iconst_m1" => stack.push("-1".into()),
            "iconst_0" | "lconst_0" | "fconst_0" | "dconst_0" => stack.push("0".into()),
            "iconst_1" | "lconst_1" | "fconst_1" | "dconst_1" => stack.push("1".into()),
            "iconst_2" | "fconst_2" => stack.push("2".into()),
            "iconst_3" => stack.push("3".into()),
            "iconst_4" => stack.push("4".into()),
            "iconst_5" => stack.push("5".into()),
            "bipush" | "sipush" => stack.push(op.trim().to_string()),
            "ldc" | "ldc_w" | "ldc2_w" => {
                let val = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ")
                    .to_string();
                stack.push(val);
            }
            "iload" | "lload" | "fload" | "dload" | "aload" => {
                let n: i64 = op.trim().parse().unwrap_or(-1);
                stack.push(local_name(n));
            }
            "iload_0" | "lload_0" | "fload_0" | "dload_0" | "aload_0" => stack.push(local_name(0)),
            "iload_1" | "lload_1" | "fload_1" | "dload_1" | "aload_1" => stack.push(local_name(1)),
            "iload_2" | "lload_2" | "fload_2" | "dload_2" | "aload_2" => stack.push(local_name(2)),
            "iload_3" | "lload_3" | "fload_3" | "dload_3" | "aload_3" => stack.push(local_name(3)),
            "istore" | "lstore" | "fstore" | "dstore" | "astore" => {
                let n: i64 = op.trim().parse().unwrap_or(-1);
                let v = stack.pop().unwrap_or_else(|| "/*empty*/".into());
                lines.push(PseudoLine::new(
                    1,
                    format!("{} = {v};", local_name(n)),
                    Some(a),
                ));
            }
            "istore_0" | "lstore_0" | "fstore_0" | "dstore_0" | "astore_0" => {
                let v = stack.pop().unwrap_or_else(|| "/*empty*/".into());
                lines.push(PseudoLine::new(
                    1,
                    format!("{} = {v};", local_name(0)),
                    Some(a),
                ));
            }
            "istore_1" | "lstore_1" | "fstore_1" | "dstore_1" | "astore_1" => {
                let v = stack.pop().unwrap_or_else(|| "/*empty*/".into());
                lines.push(PseudoLine::new(
                    1,
                    format!("{} = {v};", local_name(1)),
                    Some(a),
                ));
            }
            "istore_2" | "lstore_2" | "fstore_2" | "dstore_2" | "astore_2" => {
                let v = stack.pop().unwrap_or_else(|| "/*empty*/".into());
                lines.push(PseudoLine::new(
                    1,
                    format!("{} = {v};", local_name(2)),
                    Some(a),
                ));
            }
            "istore_3" | "lstore_3" | "fstore_3" | "dstore_3" | "astore_3" => {
                let v = stack.pop().unwrap_or_else(|| "/*empty*/".into());
                lines.push(PseudoLine::new(
                    1,
                    format!("{} = {v};", local_name(3)),
                    Some(a),
                ));
            }
            "iaload" | "laload" | "faload" | "daload" | "aaload" | "baload" | "caload"
            | "saload" => {
                let idx = stack.pop().unwrap_or_else(|| "?".into());
                let arr = stack.pop().unwrap_or_else(|| "?".into());
                stack.push(format!("{arr}[{idx}]"));
            }
            "iastore" | "lastore" | "fastore" | "dastore" | "aastore" | "bastore" | "castore"
            | "sastore" => {
                let val = stack.pop().unwrap_or_else(|| "?".into());
                let idx = stack.pop().unwrap_or_else(|| "?".into());
                let arr = stack.pop().unwrap_or_else(|| "?".into());
                lines.push(PseudoLine::new(
                    1,
                    format!("{arr}[{idx}] = {val};"),
                    Some(a),
                ));
            }
            "pop" => {
                let _ = stack.pop();
            }
            "pop2" => {
                let _ = stack.pop();
                let _ = stack.pop();
            }
            "dup" => {
                if let Some(v) = stack.last().cloned() {
                    stack.push(v);
                }
            }
            "dup_x1" => {
                if stack.len() >= 2 {
                    let v = stack.pop().unwrap();
                    let v2 = stack.pop().unwrap();
                    stack.push(v.clone());
                    stack.push(v2);
                    stack.push(v);
                }
            }
            "swap" => {
                if stack.len() >= 2 {
                    let a1 = stack.pop().unwrap();
                    let b1 = stack.pop().unwrap();
                    stack.push(a1);
                    stack.push(b1);
                }
            }
            "iadd" | "ladd" | "fadd" | "dadd" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} + {b})"));
            }
            "isub" | "lsub" | "fsub" | "dsub" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} - {b})"));
            }
            "imul" | "lmul" | "fmul" | "dmul" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} * {b})"));
            }
            "idiv" | "ldiv" | "fdiv" | "ddiv" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} / {b})"));
            }
            "irem" | "lrem" | "frem" | "drem" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} % {b})"));
            }
            "ineg" | "lneg" | "fneg" | "dneg" => {
                let v = stack.pop().unwrap_or("?".into());
                stack.push(format!("(-{v})"));
            }
            "ishl" | "lshl" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} << {b})"));
            }
            "ishr" | "lshr" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} >> {b})"));
            }
            "iushr" | "lushr" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} >>> {b})"));
            }
            "iand" | "land" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} & {b})"));
            }
            "ior" | "lor" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} | {b})"));
            }
            "ixor" | "lxor" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("({a1} ^ {b})"));
            }
            "iinc" => {
                let mut parts = op.split(',').map(|s| s.trim());
                let idx = parts.next().unwrap_or("0").parse::<i64>().unwrap_or(0);
                let c = parts.next().unwrap_or("0");
                let ln = local_name(idx);
                let sign = if c.starts_with('-') { "" } else { "+" };
                lines.push(PseudoLine::new(
                    1,
                    format!("{ln} = {ln} {sign}{c};"),
                    Some(a),
                ));
            }
            "i2l" | "i2f" | "i2d" | "l2i" | "l2f" | "l2d" | "f2i" | "f2l" | "f2d" | "d2i"
            | "d2l" | "d2f" | "i2b" | "i2c" | "i2s" => {
                let v = stack.pop().unwrap_or("?".into());
                let ty = match mnem {
                    "i2l" | "f2l" | "d2l" => "long",
                    "i2f" | "l2f" | "d2f" => "float",
                    "i2d" | "l2d" | "f2d" => "double",
                    "i2b" => "byte",
                    "i2c" => "char",
                    "i2s" => "short",
                    _ => "int",
                };
                stack.push(format!("({ty}){v}"));
            }
            "lcmp" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("lcmp({a1}, {b})"));
            }
            "fcmpl" | "fcmpg" | "dcmpl" | "dcmpg" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                stack.push(format!("{mnem}({a1}, {b})"));
            }
            "ifeq" | "ifne" | "iflt" | "ifge" | "ifgt" | "ifle" => {
                let v = stack.pop().unwrap_or("?".into());
                let cond = match mnem {
                    "ifeq" => "== 0",
                    "ifne" => "!= 0",
                    "iflt" => "< 0",
                    "ifge" => ">= 0",
                    "ifgt" => "> 0",
                    "ifle" => "<= 0",
                    _ => "?",
                };
                let t = ins
                    .target
                    .map(|x| format!("label_{x:x}"))
                    .unwrap_or_else(|| op.to_string());
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({v} {cond}) goto {t};"),
                    Some(a),
                ));
            }
            "if_icmpeq" | "if_icmpne" | "if_icmplt" | "if_icmpge" | "if_icmpgt" | "if_icmple"
            | "if_acmpeq" | "if_acmpne" => {
                let b = stack.pop().unwrap_or("?".into());
                let a1 = stack.pop().unwrap_or("?".into());
                let cond = match mnem {
                    "if_icmpeq" | "if_acmpeq" => "==",
                    "if_icmpne" | "if_acmpne" => "!=",
                    "if_icmplt" => "<",
                    "if_icmpge" => ">=",
                    "if_icmpgt" => ">",
                    "if_icmple" => "<=",
                    _ => "?",
                };
                let t = ins
                    .target
                    .map(|x| format!("label_{x:x}"))
                    .unwrap_or_else(|| op.to_string());
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({a1} {cond} {b}) goto {t};"),
                    Some(a),
                ));
            }
            "ifnull" | "ifnonnull" => {
                let v = stack.pop().unwrap_or("?".into());
                let cond = if mnem == "ifnull" {
                    "== null"
                } else {
                    "!= null"
                };
                let t = ins
                    .target
                    .map(|x| format!("label_{x:x}"))
                    .unwrap_or_else(|| op.to_string());
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({v} {cond}) goto {t};"),
                    Some(a),
                ));
            }
            "goto" | "goto_w" => {
                let t = ins
                    .target
                    .map(|x| format!("label_{x:x}"))
                    .unwrap_or_else(|| op.to_string());
                flush_stack(&mut stack, &mut lines, a);
                lines.push(PseudoLine::new(1, format!("goto {t};"), Some(a)));
            }
            "jsr" | "jsr_w" => {
                let t = ins
                    .target
                    .map(|x| format!("label_{x:x}"))
                    .unwrap_or_else(|| op.to_string());
                stack.push(format!("retaddr_{t}"));
                lines.push(PseudoLine::new(1, format!("jsr {t};"), Some(a)));
            }
            "ret" | "wide ret" => {
                lines.push(PseudoLine::new(1, format!("ret {op};"), Some(a)));
            }
            "tableswitch" | "lookupswitch" => {
                let key = stack.pop().unwrap_or("?".into());
                flush_stack(&mut stack, &mut lines, a);
                lines.push(PseudoLine::new(
                    1,
                    format!("switch ({key}) {{ /* {op} */ }}"),
                    Some(a),
                ));
            }
            "ireturn" | "lreturn" | "freturn" | "dreturn" | "areturn" => {
                let v = stack.pop().unwrap_or("?".into());
                lines.push(PseudoLine::new(1, format!("return {v};"), Some(a)));
            }
            "return" => {
                lines.push(PseudoLine::new(1, "return;".to_string(), Some(a)));
            }
            "getstatic" => {
                let name = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ")
                    .to_string();
                stack.push(name);
            }
            "putstatic" => {
                let name = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ")
                    .to_string();
                let v = stack.pop().unwrap_or("?".into());
                lines.push(PseudoLine::new(1, format!("{name} = {v};"), Some(a)));
            }
            "getfield" => {
                let obj = stack.pop().unwrap_or("?".into());
                let name = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ");
                let field = name
                    .rsplit('.')
                    .next()
                    .unwrap_or(name)
                    .split(':')
                    .next()
                    .unwrap_or(name);
                stack.push(format!("{obj}.{field}"));
            }
            "putfield" => {
                let v = stack.pop().unwrap_or("?".into());
                let obj = stack.pop().unwrap_or("?".into());
                let name = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ");
                let field = name
                    .rsplit('.')
                    .next()
                    .unwrap_or(name)
                    .split(':')
                    .next()
                    .unwrap_or(name);
                lines.push(PseudoLine::new(1, format!("{obj}.{field} = {v};"), Some(a)));
            }
            "invokevirtual" | "invokespecial" | "invokestatic" | "invokeinterface"
            | "invokedynamic" => {
                let sig = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ")
                    .to_string();
                // get arg count from descriptor
                let desc = sig.rsplit(':').next().unwrap_or("()V");
                let desc = if desc.contains('(') { desc } else { "()V" };
                let (arg_types, ret) = describe_method(desc);
                let mut call_args: Vec<String> = Vec::new();
                for _ in 0..arg_types.len() {
                    call_args.push(stack.pop().unwrap_or("?".into()));
                }
                call_args.reverse();
                let recv = if mnem == "invokestatic" || mnem == "invokedynamic" {
                    None
                } else {
                    Some(stack.pop().unwrap_or("?".into()))
                };
                let target_name = sig.split(':').next().unwrap_or(&sig);
                let target_name = target_name.rsplit('.').next().unwrap_or(target_name);
                let call = if mnem == "invokedynamic" {
                    let name = sig.split(':').next().unwrap_or(&sig);
                    format!("{name}({})", call_args.join(", "))
                } else if let Some(r) = recv {
                    format!("{r}.{target_name}({})", call_args.join(", "))
                } else {
                    format!("{sig}({})", call_args.join(", "))
                };
                let bootstrap_suffix = if mnem == "invokedynamic" {
                    match insn_cp_index(ins).and_then(|idx| cp.invoke_dynamic(idx)) {
                        Some((_, _, bs)) => match bootstrap_methods.get(bs as usize) {
                            Some(b) => {
                                format!(" // bootstrap={} args=[{}]", b.handle, b.args.join(", "))
                            }
                            None => {
                                format!(" // bootstrap=#{bs} (missing BootstrapMethods entry)")
                            }
                        },
                        None => String::new(),
                    }
                } else {
                    String::new()
                };
                if ret == "void" {
                    lines.push(PseudoLine::new(
                        1,
                        format!("{call};{bootstrap_suffix}"),
                        Some(a),
                    ));
                } else {
                    let t = new_tmp(&mut tmp_idx);
                    lines.push(PseudoLine::new(
                        1,
                        format!("{ret} {t} = {call};{bootstrap_suffix}"),
                        Some(a),
                    ));
                    stack.push(t);
                }
            }
            "new" => {
                let name = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ")
                    .to_string();
                stack.push(format!("new {name}"));
            }
            "newarray" | "anewarray" => {
                let count = stack.pop().unwrap_or("?".into());
                let ty = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ")
                    .to_string();
                stack.push(format!("new {ty}[{count}]"));
            }
            "arraylength" => {
                let arr = stack.pop().unwrap_or("?".into());
                stack.push(format!("{arr}.length"));
            }
            "athrow" => {
                let v = stack.pop().unwrap_or("?".into());
                lines.push(PseudoLine::new(1, format!("throw {v};"), Some(a)));
            }
            "checkcast" => {
                let v = stack.pop().unwrap_or("?".into());
                let ty = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ");
                stack.push(format!("(({ty}){v})"));
            }
            "instanceof" => {
                let v = stack.pop().unwrap_or("?".into());
                let ty = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ");
                stack.push(format!("({v} instanceof {ty})"));
            }
            "monitorenter" => {
                let v = stack.pop().unwrap_or("?".into());
                lines.push(PseudoLine::new(1, format!("monitorenter({v});"), Some(a)));
            }
            "monitorexit" => {
                let v = stack.pop().unwrap_or("?".into());
                lines.push(PseudoLine::new(1, format!("monitorexit({v});"), Some(a)));
            }
            "multianewarray" => {
                let dims = op
                    .split(',')
                    .nth(1)
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .unwrap_or(1);
                let mut counts = Vec::new();
                for _ in 0..dims {
                    counts.push(stack.pop().unwrap_or("?".into()));
                }
                counts.reverse();
                let ty = ins
                    .comment
                    .as_deref()
                    .unwrap_or(op)
                    .trim_start_matches("; ")
                    .to_string();
                stack.push(format!("new {ty}[{}]", counts.join("][")));
            }
            _ => {
                // unknown: show as comment with stack effect unknown
                if !op.is_empty() {
                    lines.push(PseudoLine::new(1, format!("// {mnem} {op}"), Some(a)));
                } else {
                    lines.push(PseudoLine::new(1, format!("// {mnem}"), Some(a)));
                }
            }
        }
    }
    if !stack.is_empty() {
        lines.push(PseudoLine::new(
            1,
            format!("// stack at end: {}", stack.join(", ")),
            None,
        ));
    }
    for (s, e, h, c) in &code.exception_table {
        let catch = catch_type_name(cp, *c);
        lines.push(PseudoLine::new(
            1,
            format!("// try [{s:#x}..{e:#x}) catch({catch}) -> {h:#x}"),
            None,
        ));
    }
    lines.push(PseudoLine::new(0, "}".to_string(), None));
    lines
}

/// Surface Code sub-attribute detail on the listing: exception-table
/// catch types at their handler pc, line numbers at their start_pc,
/// and a StackMapTable snapshot at each frame pc. Called after
/// `lift_pseudocode`, which reads `ins.comment` for CP operands.
/// Pcs that are not instruction boundaries are dropped silently.
fn attach_code_attr_comments(insns: &mut [Instruction], code: &CodeAttr, cp: &CpPool, base: u64) {
    let at_pc = |insns: &mut [Instruction], pc: u64, text: String| {
        if let Some(ins) = insns.iter_mut().find(|i| i.addr == base + pc) {
            append_insn_comment(ins, &text);
        }
    };
    for (s, e, h, c) in &code.exception_table {
        at_pc(
            insns,
            *h as u64,
            format!("catch: {} (try {s:#x}..{e:#x})", catch_type_name(cp, *c)),
        );
    }
    for (pc, line) in &code.line_numbers {
        at_pc(insns, *pc as u64, format!("line {line}"));
    }
    for frame in &code.stack_maps {
        let locals: Vec<String> = frame.locals.iter().map(|v| vti_name(cp, v)).collect();
        let mut text = format!("stackmap({}): locals=[{}]", frame.kind, locals.join(","));
        if !frame.stack.is_empty() {
            let stack: Vec<String> = frame.stack.iter().map(|v| vti_name(cp, v)).collect();
            text.push_str(&format!(" stack=[{}]", stack.join(",")));
        }
        at_pc(insns, frame.pc as u64, text);
    }
}

/// Append the BootstrapMethods resolution to each `invokedynamic`
/// instruction's comment, after lifting (the lift already consumed the
/// pre-lift `name:descriptor` comment from `annotate_insn`):
/// `invokedynamic <name><descriptor> bootstrap=<handle> args=[...]`.
fn attach_invokedynamic_comments(
    insns: &mut [Instruction],
    cp: &CpPool,
    bootstrap_methods: &[BootstrapMethod],
) {
    for ins in insns.iter_mut() {
        if ins.mnemonic != "invokedynamic" {
            continue;
        }
        let Some(idx) = insn_cp_index(ins) else {
            continue;
        };
        let Some((name, desc, bs_idx)) = cp.invoke_dynamic(idx) else {
            continue;
        };
        let text = match bootstrap_methods.get(bs_idx as usize) {
            Some(b) => format!(
                "invokedynamic {name}{desc} bootstrap={} args=[{}]",
                b.handle,
                b.args.join(", ")
            ),
            None => format!(
                "invokedynamic {name}{desc} bootstrap=#{bs_idx} (missing BootstrapMethods entry)"
            ),
        };
        append_insn_comment(ins, &text);
    }
}

fn load_class_bytes(bytes: &[u8], db: &mut Database, source_label: &str) -> Result<(), String> {
    let ParsedClass {
        cp,
        minor_version,
        major_version,
        access: _class_access,
        this_class,
        this_name,
        super_name,
        fields,
        methods,
        class_signature,
        bootstrap_methods,
        permitted_subclasses,
        notes: class_attr_notes,
        record_components,
        nest_host,
        nest_members,
        inner_classes,
    } = parse_class(bytes)?;
    if db.title.is_empty() || db.title == "untitled" || db.title == "Java" {
        db.title = this_name.clone();
    }
    let version_label = if major_version >= 49 {
        format!(" Java {}", major_version - 44)
    } else {
        String::new()
    };
    let preview_label = if minor_version == 65535 {
        " preview"
    } else {
        ""
    };
    db.load_messages.push(format!(
        "[java] class {this_name} extends {super_name} ({} methods, class file version {major_version}.{minor_version}{version_label}{preview_label}) from {source_label}",
        methods.len()
    ));
    for note in &class_attr_notes {
        db.load_messages.push(format!("[java] {this_name}: {note}"));
    }
    if let Some(sig) = &class_signature {
        db.load_messages.push(format!(
            "[java] class Signature {this_name}{}",
            render_class_signature_tail(sig)
        ));
    }
    for f in &fields {
        if let Some(note) = &f.signature_note {
            db.load_messages
                .push(format!("[java] {this_name}.{}: {note}", f.name));
        }
        if let Some(sig) = &f.signature {
            db.load_messages
                .push(format!("[java] Field {this_name}.{}: {sig}", f.name));
        }
    }
    for (i, b) in bootstrap_methods.iter().enumerate() {
        db.load_messages.push(format!(
            "[java] {this_name}: BootstrapMethods[{i}] {} args=[{}]",
            b.handle,
            b.args.join(", ")
        ));
    }
    if let Some(permitted) = &permitted_subclasses {
        let total = permitted.len();
        let shown = &permitted[..total.min(MAX_PERMITTED_SUBCLASSES_SHOWN)];
        let mut list = shown.join(", ");
        if total > shown.len() {
            list.push_str(&format!(
                ", ... (+{} more, {total} total)",
                total - shown.len()
            ));
        }
        db.load_messages
            .push(format!("[java] sealed {this_name} permits [{list}]"));
    }
    if let Some(components) = &record_components {
        if components.is_empty() {
            db.load_messages
                .push(format!("[java] Record {this_name}: (no components)"));
        } else {
            let parts: Vec<String> = components
                .iter()
                .map(|c| {
                    format!(
                        "{} {} ({})",
                        c.name,
                        descriptor_type_name(&c.descriptor),
                        c.descriptor
                    )
                })
                .collect();
            db.load_messages
                .push(format!("[java] Record {this_name}: {}", parts.join(", ")));
        }
        let lt = record_local_type(&this_name, components);
        if !db.local_types.iter().any(|t| t.name == lt.name) {
            db.local_types.push(lt);
        }
    }
    if let Some(host) = &nest_host {
        db.load_messages.push(format!(
            "[java] NestHost: {host} members=[{this_name}] \
             (from NestHost; the full member list is on the host's NestMembers attribute)"
        ));
    }
    if let Some(members) = &nest_members {
        db.load_messages.push(format!(
            "[java] NestHost: {this_name} members=[{}]",
            members.join(", ")
        ));
    }
    let mut other_entries: Vec<String> = Vec::new();
    for entry in &inner_classes {
        if entry.inner_index == this_class || entry.inner == this_name {
            db.load_messages.push(format!(
                "[java] {this_name}: InnerClasses inner={} name={} outer={} flags={} (0x{:04X})",
                entry.inner,
                entry.inner_name.as_deref().unwrap_or("<anonymous>"),
                entry.outer.as_deref().unwrap_or("<none>"),
                inner_class_access_flags(entry.access),
                entry.access
            ));
        } else {
            other_entries.push(format!(
                "{} ({})",
                entry.inner,
                inner_class_access_flags(entry.access)
            ));
        }
    }
    if !other_entries.is_empty() {
        db.load_messages.push(format!(
            "[java] {this_name}: InnerClasses entries=[{}]",
            other_entries.join(", ")
        ));
    }
    let base = (db.functions.len() as u64 + 1) * 0x10000;
    for (mi, m) in methods.iter().enumerate() {
        let full_name = format!("{}.{name}{desc}", this_name, name = m.name, desc = m.desc);
        let mut instructions: Vec<Instruction> = Vec::new();
        let pseudo: Vec<PseudoLine>;
        let addr = base + (mi as u64) * 0x1000;
        let end: u64;
        if let Some(note) = &m.signature_note {
            db.load_messages
                .push(format!("[java] {this_name}.{}: {note}", m.name));
        }
        if let Some(code) = &m.code {
            instructions = crate::isa::jvm::sweep(&code.code, addr);
            // annotate CP refs
            for ins in &mut instructions {
                annotate_insn(ins, &cp);
            }
            pseudo = lift_pseudocode(&this_name, m, &cp, &instructions, &bootstrap_methods);
            attach_code_attr_comments(&mut instructions, code, &cp, addr);
            attach_invokedynamic_comments(&mut instructions, &cp, &bootstrap_methods);
            for (pc, line) in &code.line_numbers {
                db.line_info
                    .insert(addr + *pc as u64, format!("line {line}"));
            }
            for note in &code.attr_notes {
                db.load_messages
                    .push(format!("[java] {this_name}.{}: {note}", m.name));
            }
            for (s, e, h, c) in &code.exception_table {
                db.load_messages.push(format!(
                    "[java] {this_name}.{}: try [{s:#x}..{e:#x}) catch({}) -> handler {h:#x}",
                    m.name,
                    catch_type_name(&cp, *c)
                ));
            }
            if !code.stack_maps.is_empty() || !code.line_numbers.is_empty() {
                db.load_messages.push(format!(
                    "[java] {this_name}.{}: StackMapTable {} frame(s), LineNumberTable {} entr{}",
                    m.name,
                    code.stack_maps.len(),
                    code.line_numbers.len(),
                    if code.line_numbers.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                ));
            }
            end = addr + code.code.len() as u64;
        } else {
            pseudo = lift_pseudocode(&this_name, m, &cp, &instructions, &bootstrap_methods);
            end = addr;
        }
        let prototype = pseudo
            .first()
            .map(|p| p.text.clone())
            .unwrap_or_else(|| full_name.clone());
        if m.signature.is_some() {
            db.java_method_signatures.insert(addr, prototype.clone());
        }
        db.functions.push(Function {
            addr,
            end,
            name: full_name,
            instructions,
            pseudo,
            prototype,
            debug_locals: Vec::new(),
            library: None,
        });
    }
    Ok(())
}

fn is_class(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == [0xCA, 0xFE, 0xBA, 0xBE]
}
fn is_zip(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..4] == b"PK\x03\x04" || bytes.starts_with(b"PK\x05\x06")
}

const MAX_DECOMPRESSED_ENTRY_BYTES: usize = 64 * 1024 * 1024;

/// Inflate one DEFLATED (method 8) entry. ZIP method 8 is a raw
/// RFC 1951 stream, so `formats::inflate::inflate` applies directly.
/// The declared uncompressed size is checked against the per-entry
/// cap before inflating (zip-bomb guard); the inflated length is
/// checked against the cap and the declared size afterwards. On any
/// failure the returned message reports the entry without inflating it.
fn decompress_deflated_entry(
    name: &str,
    compressed: &[u8],
    uncomp_size: usize,
) -> Result<Vec<u8>, String> {
    if uncomp_size > MAX_DECOMPRESSED_ENTRY_BYTES {
        return Err(format!(
            "[java] {name}: deflated ({} -> {uncomp_size} bytes), reported, not inflated: exceeds {MAX_DECOMPRESSED_ENTRY_BYTES}-byte per-entry limit (zip-bomb guard)",
            compressed.len()
        ));
    }
    match crate::formats::inflate::inflate(compressed) {
        Ok(data) if data.len() > MAX_DECOMPRESSED_ENTRY_BYTES => Err(format!(
            "[java] {name}: deflated entry inflated to {} bytes, exceeds {MAX_DECOMPRESSED_ENTRY_BYTES}-byte per-entry limit, reported, not inflated (zip-bomb guard)",
            data.len()
        )),
        Ok(data) if uncomp_size != 0 && data.len() != uncomp_size => Err(format!(
            "[java] {name}: deflated entry inflated to {} bytes but ZIP header declares {uncomp_size} bytes, reported, not inflated",
            data.len()
        )),
        Ok(data) => Ok(data),
        Err(e) => Err(format!(
            "[java] {name}: deflated ({} -> {uncomp_size} bytes), reported, not inflated: {e}",
            compressed.len()
        )),
    }
}

fn parse_zip_entries(bytes: &[u8]) -> (Vec<(String, Vec<u8>)>, Vec<String>) {
    // Minimal central directory parse. Returns (name, data) for stored and inflated entries and
    // messages for entries that could not be unpacked.
    let mut out = Vec::new();
    let mut msgs = Vec::new();
    // Shared bounded EOCD + central directory + local header parser.
    if let Ok(eocd) = super::zip::find_eocd(bytes)
        && let Ok(entries) = super::zip::central_entries(bytes, &eocd)
    {
        for entry in &entries {
            if !entry.name.ends_with(".class") {
                continue;
            }
            let compressed = match super::zip::entry_data_range(bytes, entry) {
                Ok(range) => &bytes[range],
                Err(_) => {
                    msgs.push(format!(
                        "[java] {}: local header missing or truncated",
                        entry.name
                    ));
                    continue;
                }
            };
            if entry.method == 0 {
                out.push((entry.name.clone(), compressed.to_vec()));
            } else if entry.method == 8 {
                match decompress_deflated_entry(&entry.name, compressed, entry.uncomp_size) {
                    Ok(data) => out.push((entry.name.clone(), data)),
                    Err(msg) => msgs.push(msg),
                }
            } else {
                msgs.push(format!(
                    "[java] {}: unsupported compression method {}, skipped",
                    entry.name, entry.method
                ));
            }
        }
    } else {
        // fallback: scan local file headers
        let mut p = 0usize;
        while p + 30 <= bytes.len() {
            if !bytes[p..].starts_with(b"PK\x03\x04") {
                p += 1;
                continue;
            }
            let method = u16::from_le_bytes(bytes[p + 8..p + 10].try_into().unwrap_or([0; 2]));
            let comp_size =
                u32::from_le_bytes(bytes[p + 18..p + 22].try_into().unwrap_or([0; 4])) as usize;
            let uncomp_size =
                u32::from_le_bytes(bytes[p + 22..p + 26].try_into().unwrap_or([0; 4])) as usize;
            let name_len =
                u16::from_le_bytes(bytes[p + 26..p + 28].try_into().unwrap_or([0; 2])) as usize;
            let extra_len =
                u16::from_le_bytes(bytes[p + 28..p + 30].try_into().unwrap_or([0; 2])) as usize;
            let name = String::from_utf8_lossy(bytes.get(p + 30..p + 30 + name_len).unwrap_or(&[]))
                .into_owned();
            let data_off = p + 30 + name_len + extra_len;
            if name.ends_with(".class") {
                if method == 0 && data_off + comp_size <= bytes.len() {
                    out.push((name.clone(), bytes[data_off..data_off + comp_size].to_vec()));
                } else if method == 8 {
                    let compressed = data_off
                        .checked_add(comp_size)
                        .and_then(|end| bytes.get(data_off..end));
                    match compressed {
                        Some(compressed) => {
                            match decompress_deflated_entry(&name, compressed, uncomp_size) {
                                Ok(data) => out.push((name.clone(), data)),
                                Err(msg) => msgs.push(msg),
                            }
                        }
                        None => msgs.push(format!(
                            "[java] {name}: deflated, reported, not inflated: entry data out of bounds"
                        )),
                    }
                }
            }
            p = data_off + comp_size;
            if comp_size == 0 {
                p += 1;
            } // avoid infinite loop on malformed
        }
    }
    (out, msgs)
}

impl BinaryFormat for JavaClassLoader {
    fn id(&self) -> &'static str {
        "java"
    }
    fn name(&self) -> &'static str {
        "Java class/JAR"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        if is_class(bytes) {
            return true;
        }
        if is_zip(bytes) {
            // quick heuristic: contains ".class" name
            return bytes.windows(6).any(|w| w == b".class");
        }
        false
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "java".into());
        let mut db = Database::new(&title, "JVM bytecode");
        db.path = path;
        db.isa = "jvm".to_string();
        db.format = "java".to_string();
        db.calling_convention = Some("JVM stack machine".to_string());
        if is_class(bytes) {
            load_class_bytes(bytes, &mut db, &title)?;
        } else if is_zip(bytes) {
            let (entries, msgs) = parse_zip_entries(bytes);
            db.load_messages.extend(msgs);
            if entries.is_empty() {
                db.load_messages
                    .push("[java] no .class entries found in JAR".into());
            }
            for (name, data) in entries {
                if let Err(e) = load_class_bytes(&data, &mut db, &name) {
                    db.load_messages
                        .push(format!("[java] failed to parse {name}: {e}"));
                }
            }
        } else {
            return Err("not a Java class or JAR".into());
        }
        if db.functions.is_empty() {
            db.load_messages.push("[java] no methods loaded".into());
        }
        Ok(db)
    }
}

pub fn load_java_source(bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
    let title = path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "source.java".into());
    let mut db = Database::new(&title, "Java source");
    db.path = path.clone();
    db.isa = "jvm".to_string();
    db.format = "java-source".to_string();
    let text = String::from_utf8_lossy(bytes).into_owned();
    let mut pseudo: Vec<PseudoLine> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let indent =
            (line.chars().take_while(|c| *c == ' ' || *c == '\t').count() / 4).min(20) as u8;
        pseudo.push(PseudoLine::new(
            indent,
            line.trim_end().to_string(),
            Some((i + 1) as u64),
        ));
    }
    // try to pick a class name
    let name = path
        .as_ref()
        .and_then(|p| p.file_stem())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "JavaSource".into());
    db.functions.push(Function {
        addr: 0,
        end: text.lines().count() as u64,
        name: name.clone(),
        instructions: Vec::new(),
        pseudo,
        prototype: format!("// Java source: {name}"),
        debug_locals: Vec::new(),
        library: None,
    });
    // also add the raw text as a segment for completeness
    db.segments.push(crate::model::Segment {
        name: "SOURCE".to_string(),
        addr: 0,
        data: bytes.to_vec(),
        file_offset: 0,
        executable: false,
        writable: false,
    });
    db.load_messages.push(format!(
        "[java] loaded Java source {title} ({} lines)",
        text.lines().count()
    ));
    Ok(db)
}

pub fn is_java_source_path(path: Option<&std::path::Path>) -> bool {
    path.and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("java"))
        .unwrap_or(false)
}
