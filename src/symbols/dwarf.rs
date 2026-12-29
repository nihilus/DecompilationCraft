//! DWARF parsing (v2-v5): compile units, abbreviation tables, DIE walk
//! for subprograms and their locals, and the line program for
//! address -> `file:line`. Bounds-checked throughout; hostile debug
//! sections yield short results, never panics.

use crate::model::Database;
use std::collections::{HashMap, HashSet};

/// Resolved DWARF frame facts for one function, keyed by entry address
/// in [`crate::model::Database::dwarf_frame`]. Formal parameters are
/// kept apart from local variables so one can never be mistaken for the
/// other when seeding the lifter's argument and local slots.
#[derive(Clone, Debug, Default)]
pub struct DwarfFrameInfo {
    /// `DW_TAG_formal_parameter` names in declaration order, paired
    /// with their decoded `DW_AT_location` (empty when absent).
    pub params: Vec<(String, String)>,
    /// `DW_TAG_variable` names paired with their decoded `DW_AT_location`.
    pub locals: Vec<(String, String)>,
    /// `(name, type_name)` for formal parameters and variables whose
    /// `DW_AT_type` resolved to a name.
    pub var_types: Vec<(String, String)>,
    /// Decoded `DW_AT_frame_base` expression (`"call_frame_cfa"`,
    /// `"breg7+16"`, ...). Resolved against the function's prologue
    /// end by the lifter, since CFA changes across the prologue.
    pub frame_base: Option<String>,
}

impl DwarfFrameInfo {
    /// Build exact frame facts from one parsed subprogram, including
    /// parameters/locals that carried no decodable location.
    pub fn from_function(df: &DwarfFunction) -> Self {
        let mut out = Self {
            params: df.param_locations.clone(),
            locals: df.local_locations.clone(),
            var_types: df.var_types.clone(),
            frame_base: df.frame_base.clone(),
        };
        for name in &df.params {
            if !out.params.iter().any(|(n, _)| n == name) {
                out.params.push((name.clone(), String::new()));
            }
        }
        for name in &df.locals {
            if !out.locals.iter().any(|(n, _)| n == name) {
                out.locals.push((name.clone(), String::new()));
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default)]
pub struct DwarfFunction {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// Target address size of the containing compilation unit.
    pub addr_size: u8,
    /// Absolute `(begin, end)` ranges from `DW_AT_ranges` (`.debug_rnglists`
    /// in DWARF5, `.debug_ranges` before), in list order; empty when the
    /// DIE carried `DW_AT_low_pc`/`DW_AT_high_pc` instead or the list
    /// could not be resolved. `addr`/`size` are synthesised from these
    /// when the DIE has no usable low/high pair (see `ranges_span`).
    pub ranges: Vec<(u64, u64)>,
    /// `DW_AT_decl_file` (0x3a) / `DW_AT_decl_line` (0x3b) of the
    /// subprogram DIE, when carried; file is a `.debug_line` file
    /// index, not resolved to a name here.
    pub decl_file: Option<u64>,
    pub decl_line: Option<u64>,
    /// `DW_TAG_formal_parameter` names in declaration order.
    pub params: Vec<String>,
    /// `DW_TAG_variable` names (true locals only; parameters are in
    /// `params`).
    pub locals: Vec<String>,
    /// Decoded `DW_AT_frame_base` (attr 0x40), e.g. `"call_frame_cfa"`
    /// or `"breg7+16"`.
    pub frame_base: Option<String>,
    /// Per-variable `DW_AT_location` (attr 0x02) decoded from a
    /// `DW_FORM_exprloc`/`DW_FORM_block*` expression, or from the
    /// covering entry of a `.debug_loclists` (DWARF5) / `.debug_loc`
    /// list, as `(name, location)` in first-seen order: `"fbreg-24"`,
    /// `"reg3"`, `"breg6+8"`, `"addr 0x401000"` (see
    /// [`decode_location`]). Only locals with a simple expression get
    /// an entry; `locals` keeps every name.
    /// Same shape for `DW_TAG_formal_parameter`.
    pub local_locations: Vec<(String, String)>,
    /// Per-formal-parameter `(name, location)` in declaration order.
    pub param_locations: Vec<(String, String)>,
    /// `(name, type_name)` for both parameters and locals, resolved
    /// post-walk from `DW_AT_type` (0x49).
    pub var_types: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
pub struct InlinedFunction {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub call_file: Option<u64>,
    pub call_line: Option<u64>,
    /// Source path resolved from `call_file` using the CU's `.debug_line`
    /// file/directory table (DWARF v2-v4 1-based, v5 0-based file indices).
    pub call_path: Option<String>,
    /// Raw DW_AT_abstract_origin reference (CU-relative for ref1/2/4/8/udata, or absolute for ref_addr).
    pub abstract_origin: Option<u64>,
    /// CU offset used to resolve CU-relative abstract_origin references.
    pub cu_offset: u64,
    /// 1-based nesting level of this inline: 1 = directly in a real
    /// subprogram, 2 = inlined into another inlined subroutine, etc.
    pub inline_depth: usize,
    /// Name of the immediately enclosing DIE (subprogram or inline).
    pub parent_name: Option<String>,
    /// Enclosing name chain from the real subprogram down to the
    /// immediate parent: `["main", "bar"]` for `foo` in `bar` in `main`.
    pub parent_chain: Vec<String>,
    /// `(parameter name, constant value)` from `DW_TAG_formal_parameter`
    /// children carrying `DW_AT_abstract_origin` and a simple constant
    /// `DW_AT_location` (`DW_OP_const*` / `DW_OP_lit*`). Register/fbreg
    /// locations are omitted rather than guessed.
    pub arguments: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
enum AttrVal {
    Unsigned(u64),
    Signed(i64),
    Str(String),
    Addr(u64),
    /// `DW_FORM_block*` / `DW_FORM_exprloc` payload (e.g. a location
    /// expression), kept verbatim for the consumer that decodes it.
    Block(Vec<u8>),
    /// `DW_FORM_rnglistx*` index into the CU's `.debug_rnglists` offsets
    /// table (`DW_AT_ranges`, 0x55); kept distinct from `Unsigned` so a
    /// sec_offset value is not mistaken for an index.
    Rnglistx(u64),
    /// `DW_FORM_loclistx` index into the CU's `.debug_loclists` offsets
    /// table (`DW_AT_location`, 0x02); kept distinct for the same reason.
    Loclistx(u64),
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn at(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }
    fn u8(&mut self) -> Result<u8, String> {
        let v = *self.bytes.get(self.pos).ok_or("dwarf: out of bounds")?;
        self.pos += 1;
        Ok(v)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("dwarf: out of bounds")?;
        let s = self
            .bytes
            .get(self.pos..end)
            .ok_or("dwarf: out of bounds")?;
        self.pos += n;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.bytes(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into().unwrap()))
    }
    fn uleb(&mut self) -> Result<u64, String> {
        let mut result: u64 = 0;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            result |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                return Err("dwarf: uleb overflow".to_string());
            }
        }
    }
    fn sleb(&mut self) -> Result<i64, String> {
        let mut result: i64 = 0;
        let mut shift = 0;
        loop {
            let b = self.u8()?;
            result |= ((b & 0x7f) as i64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && (b & 0x40) != 0 {
                    result |= -1i64 << shift;
                }
                return Ok(result);
            }
            if shift >= 64 {
                return Err("dwarf: sleb overflow".to_string());
            }
        }
    }
    fn cstr(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != 0 {
            self.pos += 1;
        }
        let s = String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned();
        self.pos += 1;
        Ok(s)
    }
    fn addr(&mut self, size: u8) -> Result<u64, String> {
        match size {
            8 => self.u64(),
            4 => Ok(self.u32()? as u64),
            2 => Ok(self.u16()? as u64),
            _ => Err("dwarf: bad address size".to_string()),
        }
    }
}

/// Decode the simple DWARF location expressions compilers emit for a
/// `DW_TAG_variable`/`DW_TAG_formal_parameter` `DW_AT_location`:
///
/// - `DW_OP_fbreg` (0x91) + SLEB128 -> `"fbreg-24"` / `"fbreg+8"`
/// - `DW_OP_reg0..31` (0x50..=0x6f) -> `"reg3"`
/// - `DW_OP_regx` (0x90) + ULEB128 -> `"reg35"`
/// - `DW_OP_breg0..31` (0x70..=0x8f) + SLEB128 -> `"breg6+8"` / `"breg6-8"`
/// - `DW_OP_addr` (0x03) -> `"addr 0x401000"`
/// - `DW_OP_push_object_address` (0x97) -> `"object"`
/// - `DW_OP_call_frame_cfa` (0x9c) -> `"call_frame_cfa"`
///
/// Trailing steps: `DW_OP_plus_uconst` (0x23) + ULEB128 appends
/// `+<n>` per step (`"reg3+8"`), `DW_OP_deref` (0x06) appends `*`
/// (`"fbreg-24*"`, the value at the location), and `DW_OP_piece`
/// (0x93) + ULEB128 appends `|piece<n>` (`"reg3|piece4"`). Anything
/// else (empty or truncated expression, unknown or trailing opcode,
/// e.g. `DW_OP_call2` frame calls) yields `None`.
///
/// `DW_OP_addr`'s operand is the target address size, which this
/// unsized entry point cannot know: it takes 8 bytes when at least 8
/// remain, otherwise the remaining bytes. The parser uses the CU's
/// address size ([`decode_location_sized`]) so a 4-byte target with a
/// `DW_OP_plus_uconst` tail decodes exactly.
pub fn decode_location(expr: &[u8]) -> Option<String> {
    decode_location_impl(expr, None)
}

/// [`decode_location`] with the CU's address size for `DW_OP_addr`.
pub fn decode_location_sized(expr: &[u8], addr_size: u8) -> Option<String> {
    decode_location_impl(expr, Some(addr_size))
}

fn decode_location_impl(expr: &[u8], addr_size: Option<u8>) -> Option<String> {
    let mut r = Reader::new(expr);
    let op = r.u8().ok()?;
    let mut out = match op {
        0x91 => format!("fbreg{:+}", r.sleb().ok()?),
        0x90 => format!("reg{}", r.uleb().ok()?),
        0x97 => "object".to_string(),
        0x9c => "call_frame_cfa".to_string(),
        0x50..=0x6f => format!("reg{}", op - 0x50),
        0x70..=0x8f => format!("breg{}{:+}", op - 0x70, r.sleb().ok()?),
        0x03 => {
            let size = match addr_size {
                Some(s @ (2 | 4 | 8)) => s as usize,
                Some(_) => return None,
                None => {
                    let rem = expr.len() - r.pos;
                    if rem == 0 {
                        return None;
                    } else if rem >= 8 {
                        8
                    } else {
                        rem
                    }
                }
            };
            let bytes = r.bytes(size).ok()?;
            let mut v: u64 = 0;
            for (i, b) in bytes.iter().enumerate() {
                v |= (*b as u64) << (8 * i);
            }
            format!("addr {v:#x}")
        }
        _ => return None,
    };
    while r.pos < expr.len() {
        match r.u8().ok()? {
            0x23 => {
                let n = r.uleb().ok()?;
                out = format!("{out}+{n}");
            }
            0x93 => {
                let n = r.uleb().ok()?;
                out = format!("{out}|piece{n}");
            }
            0x06 => out = format!("{out}*"), // DW_OP_deref
            _ => return None,
        }
    }
    Some(out)
}

/// Simple integer constant carried by an inlined formal parameter's
/// `DW_AT_location`: `DW_OP_const[1248][us]`, `DW_OP_constu/s`,
/// `DW_OP_lit0..31`, optionally finished by `DW_OP_stack_value`.
/// Register, frame-base and location-list expressions yield `None`,
/// so no argument value is fabricated for them.
fn decode_inline_arg_const(expr: &[u8]) -> Option<String> {
    let mut r = Reader::new(expr);
    let op = r.u8().ok()?;
    let value: i128 = match op {
        0x30..=0x4f => (op - 0x30) as i128,
        0x08 => r.u8().ok()? as i128,
        0x09 => r.u8().ok()? as i8 as i128,
        0x0a => r.u16().ok()? as i128,
        0x0b => r.u16().ok()? as i16 as i128,
        0x0c => r.u32().ok()? as i128,
        0x0d => r.u32().ok()? as i32 as i128,
        0x0e => r.u64().ok()? as i128,
        0x0f => r.u64().ok()? as i64 as i128,
        0x10 => r.uleb().ok()? as i128,
        0x11 => r.sleb().ok()? as i128,
        _ => return None,
    };
    if r.pos < expr.len() && r.u8().ok()? != 0x9f {
        return None;
    }
    Some(value.to_string())
}

#[derive(Clone, Debug)]
struct Abbrev {
    tag: u64,
    children: bool,
    attrs: Vec<(u64, u64, Option<i64>)>, // (attr, form, implicit const)
}

fn parse_abbrev_table(bytes: &[u8], mut pos: usize) -> Result<HashMap<u64, Abbrev>, String> {
    let mut map = HashMap::new();
    loop {
        let mut r = Reader::at(bytes, pos);
        let code = r.uleb()?;
        if code == 0 {
            break;
        }
        let tag = r.uleb()?;
        let children = r.u8()? != 0;
        pos = r.pos;
        let mut attrs = Vec::new();
        loop {
            let mut r = Reader::at(bytes, pos);
            let attr = r.uleb()?;
            let form = r.uleb()?;
            pos = r.pos;
            if attr == 0 && form == 0 {
                break;
            }
            let implicit = if form == 0x21 {
                let mut r = Reader::at(bytes, pos);
                let v = r.sleb()?;
                pos = r.pos;
                Some(v)
            } else {
                None
            };
            attrs.push((attr, form, implicit));
        }
        map.insert(
            code,
            Abbrev {
                tag,
                children,
                attrs,
            },
        );
    }
    Ok(map)
}

/// Read a 1-4 byte little-endian unsigned (DW_FORM_strx1..4/addrx1..4).
fn read_small_uint(r: &mut Reader, n: u64) -> Result<u64, String> {
    let mut v: u64 = 0;
    for i in 0..n {
        v |= (r.u8()? as u64) << (8 * i);
    }
    Ok(v)
}

/// One compilation unit as walked, kept so a DIE named by an
/// accelerator table can be re-parsed in its own CU context.
#[derive(Clone)]
struct CuContext {
    offset: u64,
    end: usize,
    die_pos: usize,
    version: u16,
    addr_size: u8,
    dwarf64: bool,
    abbrev_off: u64,
    str_base: u64,
    addr_base: u64,
    rnglists_base: u64,
    ranges_base: u64,
    loclists_base: u64,
    cu_base_addr: u64,
}

/// File/directory table of one `.debug_line` unit, kept to resolve
/// `DW_AT_call_file` on inlined subroutines.
#[derive(Clone, Debug, Default)]
struct LineFileTable {
    version: u16,
    directories: Vec<String>,
    files: Vec<(String, u64)>,
}

/// One ancestor on the DIE stack while walking inlined subroutines.
#[derive(Clone, Debug)]
struct InlineFrame {
    name: String,
    abstract_origin: Option<u64>,
    cu_offset: u64,
    is_inlined: bool,
}

/// A `DW_TAG_member` child as walked: name, its `DW_AT_type`
/// reference `(value, CU offset)`, `DW_AT_data_member_location` when
/// carried, and bitfield attributes (`DW_AT_byte_size`/`DW_AT_bit_size`
/// plus `DW_AT_data_bit_offset` for DWARF 4+ or `DW_AT_bit_offset` for
/// DWARF 2-4). Type names and missing offsets are resolved after the
/// walk completes (see `Parser::resolve_types`).
#[derive(Clone, Debug)]
struct PendingMember {
    name: String,
    type_ref: Option<(u64, u64)>,
    offset: Option<u64>,
    byte_size: Option<u64>,
    bit_size: Option<u64>,
    bit_offset: Option<u64>,
    data_bit_offset: Option<u64>,
}

/// Aggregate/enum/typedef DIE as walked, awaiting post-walk
/// resolution against the completed `die_names` map (the
/// `pending_spec` precedent): references may point at DIEs the walk
/// has not reached yet when the member/typedef is seen.
#[derive(Clone, Debug)]
struct PendingType {
    /// Absolute `.debug_info` offset of the type DIE.
    die_off: u64,
    name: String,
    specification: Option<(u64, u64)>,
    abstract_origin: Option<(u64, u64)>,
    byte_size: u64,
    is_typedef: bool,
    is_enum: bool,
    is_union: bool,
    members: Vec<PendingMember>,
    enumerators: Vec<(String, i64)>,
}

/// `DW_TAG_variable` / `DW_TAG_formal_parameter` as walked, resolved
/// post-walk so names and types inherited through `DW_AT_abstract_origin`
/// or `DW_AT_specification` are available once the whole CU is seen.
#[derive(Clone, Debug)]
struct PendingVar {
    fidx: usize,
    name: String,
    is_param: bool,
    type_ref: Option<(u64, u64)>,
    origin: Option<(u64, u64)>,
    location: Option<String>,
}

/// Depth/size caps for hostile or cyclic DWARF type graphs.
const MAX_TYPE_DEPTH: usize = 32;
const MAX_ALIAS_DEPTH: usize = 8;
const MAX_SUBRANGES: usize = 8;
const MAX_SUBROUTINE_PARAMS: usize = 64;
const MAX_PENDING_MEMBERS: usize = 4096;

struct Parser<'a> {
    info: &'a [u8],
    abbrevs: HashMap<u64, HashMap<u64, Abbrev>>,
    strtab: &'a [u8],
    line_str: &'a [u8],
    str_offsets: &'a [u8],
    addr_tab: &'a [u8],
    rnglists: &'a [u8],
    ranges_tab: &'a [u8],
    loclists: &'a [u8],
    loc_tab: &'a [u8],
    functions: Vec<DwarfFunction>,
    inlined: Vec<InlinedFunction>,
    /// Ancestor subprogram/inlined_subroutine DIEs on the current walk
    /// stack, outermost first.
    inline_stack: Vec<InlineFrame>,
    /// Enclosing frames of each `inlined` record, resolved post-walk
    /// into `parent_chain` and `parent_name`.
    pending_inline_parents: Vec<(usize, Vec<InlineFrame>)>,
    /// CU offset -> `DW_AT_stmt_list` (0x10), offset into `.debug_line`
    /// that ties `DW_AT_call_file` to the CU's file/directory table.
    cu_stmt_list: HashMap<u64, Option<u64>>,
    /// `(inlined index, abstract_origin value, constant value)` for
    /// formal parameters of inlined subroutines, resolved post-walk.
    pending_inline_args: Vec<(usize, u64, String)>,
    /// DIE offset -> name, for abstract_origin/specification resolution.
    die_names: HashMap<u64, String>,
    /// Spec-only subprograms awaiting name resolution: (function
    /// index, DW_AT_specification value, CU offset).
    pending_spec: Vec<(usize, u64, u64)>,
    /// Variables/formal parameters awaiting post-walk name and type
    /// resolution (directly, or through abstract_origin/specification).
    pending_vars: Vec<PendingVar>,
    /// Aggregate/enum/typedef DIEs awaiting post-walk resolution
    /// into `LocalType`s (see `PendingType`).
    types: Vec<PendingType>,
    /// Indices into `types` for aggregates/enums whose children are
    /// being walked; members/enumerators attach to the top.
    type_stack: Vec<usize>,
    /// DIE offset -> `DW_AT_byte_size` (0x0b), for DIEs carrying one.
    die_byte_sizes: HashMap<u64, u64>,
    /// DIE offset -> `(DW_AT_type value, CU offset)` for DIEs
    /// carrying `DW_AT_type` (0x49): the type-reference graph the
    /// post-walk resolver synthesizes names from.
    die_type_refs: HashMap<u64, (u64, u64)>,
    /// DIE offset -> tag, for DIEs in `die_type_refs` and for the
    /// unnamed type constructors (pointer/array/...) the resolver
    /// names synthetically.
    die_tags: HashMap<u64, u64>,
    /// DIE offset -> `DW_AT_encoding` (0x3e) for base types; lets an
    /// unnamed base DIE still render as `float`/`double`/`int`.
    die_encodings: HashMap<u64, u64>,
    /// DIE offset -> `DW_AT_specification`/`DW_AT_abstract_origin`
    /// references, for name/type/size fallback through alias chains.
    die_aliases: HashMap<u64, Vec<(u64, u64)>>,
    /// `DW_TAG_array_type` DIE -> subrange counts (`None` when a
    /// subrange carries no constant bound).
    array_dims: HashMap<u64, Vec<Option<u64>>>,
    /// Array type DIEs whose subrange children are being walked.
    array_stack: Vec<u64>,
    /// `DW_TAG_subroutine_type` DIE -> formal parameter type refs
    /// (`None` for an unspecified parameter).
    subroutine_params: HashMap<u64, Vec<Option<(u64, u64)>>>,
    /// Subroutine type DIEs carrying `DW_TAG_unspecified_parameters`.
    subroutine_variadic: HashSet<u64>,
    /// Subroutine type DIEs whose formal parameter children are
    /// being walked.
    subroutine_stack: Vec<u64>,
    /// First non-empty CU `DW_AT_producer` (0x25), captured during the
    /// DIE walk; see [`parse_with_producer`]/[`apply_dwarf_producer`].
    producer: Option<String>,
    cus: Vec<CuContext>,
}

impl<'a> Parser<'a> {
    fn str_at(&self, table: &[u8], off: u64) -> String {
        match table.get(off as usize..) {
            Some(s) => {
                let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                String::from_utf8_lossy(&s[..end]).into_owned()
            }
            None => String::new(),
        }
    }

    fn read_form(
        &self,
        r: &mut Reader<'a>,
        form: u64,
        addr_size: u8,
        dwarf64: bool,
        version: u16,
        implicit: Option<i64>,
        str_base: u64,
        addr_base: u64,
        indirect_depth: u32,
    ) -> Result<AttrVal, String> {
        let size_word = if dwarf64 { 8 } else { 4 };
        let val = match form {
            0x01 => AttrVal::Addr(r.addr(addr_size)?), // addr
            0x03 => {
                let n = r.u16()? as usize;
                AttrVal::Block(r.bytes(n)?.to_vec())
            }
            0x04 => {
                let n = r.u32()? as usize;
                AttrVal::Block(r.bytes(n)?.to_vec())
            }
            0x05 => AttrVal::Unsigned(r.u16()? as u64),
            0x06 => AttrVal::Unsigned(r.u32()? as u64),
            0x07 => AttrVal::Unsigned(r.u64()?),
            0x08 => AttrVal::Str(r.cstr()?), // string
            0x09 => {
                let n = r.uleb()? as usize;
                AttrVal::Block(r.bytes(n)?.to_vec())
            }
            0x0a => {
                let n = r.u8()? as usize;
                AttrVal::Block(r.bytes(n)?.to_vec())
            }
            0x0b => AttrVal::Unsigned(r.u8()? as u64),
            0x0c => AttrVal::Unsigned(r.u8()? as u64),
            0x0d => AttrVal::Signed(r.sleb()?),
            0x0e => {
                let off = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
                AttrVal::Str(self.str_at(self.strtab, off))
            }
            0x0f => AttrVal::Unsigned(r.uleb()?),
            0x10 => {
                // ref_addr: address-sized in DWARF2, offset-sized later.
                let size = if version == 2 {
                    addr_size
                } else if dwarf64 {
                    8
                } else {
                    4
                };
                AttrVal::Unsigned(r.addr(size)?)
            }
            0x11 => AttrVal::Unsigned(r.u8()? as u64),
            0x12 => AttrVal::Unsigned(r.u16()? as u64),
            0x13 => AttrVal::Unsigned(r.u32()? as u64),
            0x14 => AttrVal::Unsigned(r.u64()?),
            0x15 => AttrVal::Unsigned(r.uleb()?),
            0x16 => {
                if indirect_depth >= 64 {
                    return Err("dwarf: DW_FORM_indirect nested too deep".to_string());
                }
                let inner = r.uleb()?;
                return self.read_form(
                    r,
                    inner,
                    addr_size,
                    dwarf64,
                    version,
                    None,
                    str_base,
                    addr_base,
                    indirect_depth + 1,
                );
            }
            0x17 => {
                // sec_offset: keep the value (str/addr base attrs).
                let off = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
                AttrVal::Unsigned(off)
            }
            0x18 => {
                // exprloc
                let n = r.uleb()? as usize;
                AttrVal::Block(r.bytes(n)?.to_vec())
            }
            0x19 => AttrVal::Unsigned(1), // flag_present
            0x1a | 0x1f02 => {
                // strx / DW_FORM_GNU_str_index (0x1f02): ULEB128 index
                // into .debug_str_offsets at str_base.
                let idx = r.uleb()?;
                let at = str_base + idx * size_word;
                let off = match self
                    .str_offsets
                    .get(at as usize..at as usize + size_word as usize)
                {
                    Some(s) if size_word == 8 => u64::from_le_bytes(s.try_into().unwrap()),
                    Some(s) => u32::from_le_bytes(s.try_into().unwrap()) as u64,
                    None => 0,
                };
                AttrVal::Str(self.str_at(self.strtab, off))
            }
            0x1b | 0x1f01 => {
                // addrx / DW_FORM_GNU_addr_index (0x1f01): ULEB128
                // index into .debug_addr at addr_base.
                let idx = r.uleb()?;
                let at = addr_base + idx * addr_size as u64;
                let raw = self
                    .addr_tab
                    .get(at as usize..at as usize + addr_size as usize)
                    .unwrap_or(&[]);
                let mut v: u64 = 0;
                for (i, b) in raw.iter().enumerate() {
                    v |= (*b as u64) << (8 * i);
                }
                AttrVal::Addr(v)
            }
            0x1c => {
                r.bytes(4)?;
                AttrVal::Unsigned(0)
            }
            0x1d => {
                // strp_sup: supplementary-file string, consumed but
                // unresolved (no supplementary .debug_str here).
                let _ = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
                AttrVal::Unsigned(0)
            }
            0x1e => {
                r.bytes(16)?;
                AttrVal::Unsigned(0)
            }
            0x1f => {
                let off = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
                AttrVal::Str(self.str_at(self.line_str, off))
            }
            0x20 => {
                r.bytes(8)?;
                AttrVal::Unsigned(0)
            }
            0x24 => {
                // ref_sup8: supplementary-file reference, consumed.
                r.bytes(8)?;
                AttrVal::Unsigned(0)
            }
            0x1f20 => {
                // DW_FORM_GNU_ref_alt: offset-sized reference into an
                // alternate debug file, consumed but unresolved.
                let _ = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
                AttrVal::Unsigned(0)
            }
            0x1f21 => {
                // DW_FORM_GNU_strp_alt: offset-sized offset into an
                // alternate .debug_str, consumed but unresolved.
                let _ = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
                AttrVal::Str(String::new())
            }
            0x21 => AttrVal::Signed(implicit.unwrap_or(0)),
            // strx1..4 (0x25..0x28) / addrx1..4 (0x29..0x2c): fixed-width
            // index forms, as emitted by clang's DWARF5 output.
            0x25..=0x28 => {
                let idx = read_small_uint(r, form - 0x24)?;
                let at = str_base + idx * size_word;
                let off = match self
                    .str_offsets
                    .get(at as usize..at as usize + size_word as usize)
                {
                    Some(s) if size_word == 8 => u64::from_le_bytes(s.try_into().unwrap()),
                    Some(s) => u32::from_le_bytes(s.try_into().unwrap()) as u64,
                    None => 0,
                };
                AttrVal::Str(self.str_at(self.strtab, off))
            }
            0x29..=0x2c => {
                let idx = read_small_uint(r, form - 0x28)?;
                let at = addr_base + idx * addr_size as u64;
                let raw = self
                    .addr_tab
                    .get(at as usize..at as usize + addr_size as usize)
                    .unwrap_or(&[]);
                let mut v: u64 = 0;
                for (i, b) in raw.iter().enumerate() {
                    v |= (*b as u64) << (8 * i);
                }
                AttrVal::Addr(v)
            }
            0x22 => AttrVal::Loclistx(r.uleb()?), // DW_FORM_loclistx
            0x23 => AttrVal::Rnglistx(r.uleb()?), // DW_FORM_rnglistx
            // DW_FORM_rnglistx1..4 (0xa5..=0xa8, DWARF6/GCC-Clang
            // extension): fixed-width rnglist index forms.
            0xa5..=0xa8 => AttrVal::Rnglistx(read_small_uint(r, form - 0xa4)?),
            _ => return Err(format!("dwarf: unsupported form 0x{form:x}")),
        };
        Ok(val)
    }

    fn parse_children(
        &mut self,
        mut pos: usize,
        table: &HashMap<u64, Abbrev>,
        addr_size: u8,
        dwarf64: bool,
        version: u16,
        current_fn: Option<usize>,
        current_inlined: Option<usize>,
        depth: usize,
        str_base: &mut u64,
        addr_base: &mut u64,
        rnglists_base: &mut u64,
        ranges_base: &mut u64,
        loclists_base: &mut u64,
        cu_base_addr: &mut u64,
        cu_offset: u64,
        end: usize,
        stop_at_depth: Option<usize>,
    ) -> Result<usize, String> {
        if depth > 200 {
            return Err("dwarf: DIE nesting too deep".to_string());
        }
        loop {
            if pos >= end {
                return Ok(pos);
            }
            let die_off = pos as u64;
            let mut r = Reader::at(self.info, pos);
            let code = r.uleb()?;
            pos = r.pos;
            if code == 0 {
                return Ok(pos);
            }
            let Some(abbrev) = table.get(&code) else {
                return Err(format!("dwarf: unknown abbrev code {code}"));
            };
            let abbrev = abbrev.clone();
            let mut attrs: HashMap<u64, AttrVal> = HashMap::new();
            for (attr, form, implicit) in &abbrev.attrs {
                let mut r = Reader::at(self.info, pos);
                let v = self
                    .read_form(
                        &mut r, *form, addr_size, dwarf64, version, *implicit, *str_base,
                        *addr_base, 0,
                    )
                    .map_err(|e| {
                        format!(
                            "{e} at DIE tag={} attr={} form=0x{form:x} pos={pos}",
                            abbrev.tag, attr
                        )
                    })?;
                pos = r.pos;
                attrs.insert(*attr, v);
            }
            let get_str = |name: u64| -> Option<String> {
                match attrs.get(&name) {
                    Some(AttrVal::Str(s)) if !s.is_empty() => Some(s.clone()),
                    _ => None,
                }
            };
            let get_addr = |name: u64| -> Option<u64> {
                match attrs.get(&name) {
                    Some(AttrVal::Addr(a)) => Some(*a),
                    Some(AttrVal::Unsigned(u)) => Some(*u),
                    _ => None,
                }
            };
            let get_u64 = |name: u64| -> Option<u64> {
                match attrs.get(&name) {
                    Some(AttrVal::Unsigned(u)) => Some(*u),
                    Some(AttrVal::Addr(a)) => Some(*a),
                    Some(AttrVal::Signed(s)) if *s >= 0 => Some(*s as u64),
                    _ => None,
                }
            };
            // Compilation-unit bases (DW_AT_str_offsets_base / addr_base /
            // rnglists_base), plus the CU base address (`DW_AT_low_pc`)
            // that `DW_RLE_offset_pair` / `.debug_ranges` offsets are
            // relative to. Skeleton units (0x4a), partial units (0x3c)
            // and type units (0x41) carry the same bases.
            if abbrev.tag == 0x11 || abbrev.tag == 0x4a || abbrev.tag == 0x3c || abbrev.tag == 0x41
            {
                if let Some(AttrVal::Unsigned(u)) = attrs.get(&0x72) {
                    *str_base = *u;
                }
                if let Some(AttrVal::Unsigned(u)) = attrs.get(&0x73) {
                    *addr_base = *u;
                }
                if let Some(AttrVal::Unsigned(u)) = attrs.get(&0x2132) {
                    // DW_AT_GNU_addr_base (split-DWARF spelling of 0x73).
                    *addr_base = *u;
                }
                if let Some(AttrVal::Unsigned(u)) = attrs.get(&0x74) {
                    *rnglists_base = *u;
                }
                if let Some(AttrVal::Unsigned(u)) = attrs.get(&0x2131) {
                    *ranges_base = *u;
                }
                if let Some(AttrVal::Unsigned(u)) = attrs.get(&0x8c) {
                    *loclists_base = *u;
                }
                if let Some(a) = get_addr(0x11) {
                    *cu_base_addr = a;
                }
                if abbrev.tag == 0x11 {
                    self.cu_stmt_list.insert(cu_offset, get_u64(0x10));
                }
                // DW_AT_producer (0x25): first non-empty wins. String
                // forms only (`get_str`): DW_FORM_string/strp/line_strp/
                // strx/strx1-4; numeric forms cannot name a producer.
                if self.producer.is_none() {
                    if let Some(producer) = get_str(0x25) {
                        self.producer = Some(producer);
                    }
                }
            }
            // Record names for abstract_origin/specification resolution.
            if let Some(name) = get_str(0x03).or_else(|| get_str(0x6e)) {
                self.die_names.insert(die_off, name);
            }
            // Type-graph records for post-walk `LocalType` resolution:
            // byte sizes, DW_AT_type (0x49) references, base encodings,
            // abstract_origin/specification aliases, and the tags of
            // DIEs the resolver may be pointed at.
            if let Some(size) = get_u64(0x0b) {
                self.die_byte_sizes.insert(die_off, size);
            }
            if let Some(encoding) = get_u64(0x3e) {
                self.die_encodings.insert(die_off, encoding);
            }
            let type_ref = get_u64(0x49).map(|v| (v, cu_offset));
            if let Some(r) = type_ref {
                self.die_type_refs.insert(die_off, r);
            }
            for attr in [0x31, 0x47] {
                if let Some(origin) = get_u64(attr) {
                    self.die_aliases
                        .entry(die_off)
                        .or_default()
                        .push((origin, cu_offset));
                }
            }
            if type_ref.is_some()
                || matches!(
                    abbrev.tag,
                    0x01 | 0x02
                        | 0x04
                        | 0x0f
                        | 0x10
                        | 0x12
                        | 0x13
                        | 0x15
                        | 0x16
                        | 0x17
                        | 0x1f
                        | 0x20
                        | 0x24
                        | 0x26
                        | 0x35
                        | 0x37
                        | 0x3b
                        | 0x42
                        | 0x43
                        | 0x47
                        | 0x48
                )
            {
                self.die_tags.insert(die_off, abbrev.tag);
            }
            // Set by the aggregate/enum/array/subroutine branches below;
            // the pending entry must come off its stack once its
            // children are walked (the recursion at the bottom of this
            // loop).
            let mut pushed_type = false;
            let mut pushed_frame = false;
            let mut pushed_array = false;
            let mut pushed_subroutine = false;
            let mut this_fn = current_fn;
            let mut this_inlined = current_inlined;
            if abbrev.tag == 0x05
                && let Some(&sub_off) = self.subroutine_stack.last()
            {
                // DW_TAG_formal_parameter of a subroutine type.
                if let Some(r) = type_ref
                    && let Some(list) = self.subroutine_params.get_mut(&sub_off)
                    && list.len() < MAX_SUBROUTINE_PARAMS
                {
                    list.push(Some(r));
                }
            } else if abbrev.tag == 0x18
                && let Some(&sub_off) = self.subroutine_stack.last()
            {
                // DW_TAG_unspecified_parameters of a subroutine type.
                self.subroutine_variadic.insert(sub_off);
            } else if matches!(abbrev.tag, 0x21 | 0x45)
                && let Some(&arr_off) = self.array_stack.last()
            {
                // DW_TAG_subrange_type / generic_subrange: constant count,
                // else upper_bound - lower_bound + 1; absent bounds stay
                // unknown (`[]`).
                let lower = get_u64(0x22).unwrap_or(0);
                let count = get_u64(0x37).or_else(|| {
                    get_u64(0x2f).map(|upper| upper.saturating_sub(lower).saturating_add(1))
                });
                let dims = self.array_dims.entry(arr_off).or_default();
                if dims.len() < MAX_SUBRANGES {
                    dims.push(count);
                }
            } else if abbrev.tag == 0x2e {
                // DW_TAG_subprogram
                let name = get_str(0x03).or_else(|| get_str(0x6e));
                let ranges = self.resolve_die_ranges(
                    &attrs,
                    addr_size,
                    dwarf64,
                    *rnglists_base,
                    *ranges_base,
                    *addr_base,
                    *cu_base_addr,
                );
                let bounds = die_bounds(
                    get_addr(0x11).or_else(|| get_addr(0x52)),
                    get_addr(0x12),
                    &ranges,
                );
                let specification = get_u64(0x47).or_else(|| get_u64(0x31));
                if let Some((addr, size)) = bounds {
                    // A definition DIE may carry its name only via
                    // DW_AT_specification (0x47) or DW_AT_abstract_origin
                    // (0x31) to another DIE; keep it (unnamed for now)
                    // and resolve after the walk, when die_names is
                    // complete.
                    if name.is_some() || specification.is_some() {
                        let frame_base = match attrs.get(&0x40) {
                            Some(AttrVal::Block(bytes)) => decode_location_sized(bytes, addr_size),
                            _ => None,
                        };
                        self.functions.push(DwarfFunction {
                            name: name.clone().unwrap_or_default(),
                            addr,
                            size,
                            addr_size,
                            ranges,
                            decl_file: get_u64(0x3a),
                            decl_line: get_u64(0x3b),
                            params: Vec::new(),
                            locals: Vec::new(),
                            frame_base,
                            local_locations: Vec::new(),
                            param_locations: Vec::new(),
                            var_types: Vec::new(),
                        });
                        this_fn = Some(self.functions.len() - 1);
                        self.inline_stack.push(InlineFrame {
                            name: name.clone().unwrap_or_default(),
                            abstract_origin: specification,
                            cu_offset,
                            is_inlined: false,
                        });
                        pushed_frame = true;
                        if name.is_none() {
                            if let Some(spec) = specification {
                                self.pending_spec.push((this_fn.unwrap(), spec, cu_offset));
                            }
                        }
                    }
                }
            } else if abbrev.tag == 0x1d {
                // DW_TAG_inlined_subroutine
                let name = get_str(0x03).or_else(|| get_str(0x6e)).unwrap_or_default();
                let ranges = self.resolve_die_ranges(
                    &attrs,
                    addr_size,
                    dwarf64,
                    *rnglists_base,
                    *ranges_base,
                    *addr_base,
                    *cu_base_addr,
                );
                let bounds = die_bounds(
                    get_addr(0x11).or_else(|| get_addr(0x52)),
                    get_addr(0x12),
                    &ranges,
                );
                let abstract_origin = get_u64(0x31);
                let call_file = get_u64(0x58);
                let call_line = get_u64(0x59);
                let inline_depth = self.inline_stack.iter().filter(|f| f.is_inlined).count() + 1;
                let parent_frames = self.inline_stack.clone();
                self.inline_stack.push(InlineFrame {
                    name: name.clone(),
                    abstract_origin,
                    cu_offset,
                    is_inlined: true,
                });
                pushed_frame = true;
                // Do not attach locals inside an inlined body to the outer fn.
                this_fn = None;
                this_inlined = None;
                if let Some((addr, size)) = bounds {
                    let idx = self.inlined.len();
                    self.inlined.push(InlinedFunction {
                        name,
                        addr,
                        size,
                        call_file,
                        call_line,
                        call_path: None,
                        abstract_origin,
                        cu_offset,
                        inline_depth,
                        parent_name: None,
                        parent_chain: Vec::new(),
                        arguments: Vec::new(),
                    });
                    self.pending_inline_parents.push((idx, parent_frames));
                    this_inlined = Some(idx);
                }
            } else if abbrev.tag == 0x34 || abbrev.tag == 0x05 {
                // DW_TAG_variable (local) / DW_TAG_formal_parameter
                if abbrev.tag == 0x05
                    && let (Some(iidx), Some(AttrVal::Unsigned(origin)), Some(loc)) =
                        (this_inlined, attrs.get(&0x31), attrs.get(&0x02))
                {
                    let expr = match loc {
                        AttrVal::Block(bytes) => Some(bytes.clone()),
                        _ => self.die_location_expr(
                            loc,
                            addr_size,
                            dwarf64,
                            *loclists_base,
                            *addr_base,
                            *cu_base_addr,
                            self.inlined[iidx].addr,
                        ),
                    };
                    if let Some(value) = expr.as_deref().and_then(decode_inline_arg_const) {
                        self.pending_inline_args.push((iidx, *origin, value));
                    }
                }
                let direct_name = get_str(0x03).or_else(|| get_str(0x6e));
                let origin = get_u64(0x31)
                    .or_else(|| get_u64(0x47))
                    .map(|v| (v, cu_offset));
                if let Some(fidx) = this_fn
                    && (direct_name.is_some() || origin.is_some())
                {
                    // DW_AT_location (0x02): a block/exprloc holding a
                    // simple expression, or a `.debug_loclists` (DWARF5,
                    // loclistx/sec_offset) / `.debug_loc` (DWARF4 and
                    // earlier, sec_offset) list entry covering the
                    // enclosing function's address. Other forms leave
                    // the variable listed without a location.
                    let func_addr = self.functions[fidx].addr;
                    let location = match attrs.get(&0x02) {
                        Some(AttrVal::Block(bytes)) => decode_location_sized(bytes, addr_size),
                        Some(val) => self.resolve_die_location(
                            val,
                            addr_size,
                            dwarf64,
                            *loclists_base,
                            *addr_base,
                            *cu_base_addr,
                            func_addr,
                        ),
                        None => None,
                    };
                    self.pending_vars.push(PendingVar {
                        fidx,
                        name: direct_name.unwrap_or_default(),
                        is_param: abbrev.tag == 0x05,
                        type_ref,
                        origin,
                        location,
                    });
                }
            } else if matches!(abbrev.tag, 0x13 | 0x02 | 0x17) {
                // DW_TAG_structure_type / class_type / union_type:
                // collect the DIE; its DW_TAG_member children attach
                // via `type_stack` during the recursion below.
                self.types.push(PendingType {
                    die_off,
                    name: get_str(0x03).or_else(|| get_str(0x6e)).unwrap_or_default(),
                    specification: get_u64(0x47).map(|v| (v, cu_offset)),
                    abstract_origin: get_u64(0x31).map(|v| (v, cu_offset)),
                    byte_size: get_u64(0x0b).unwrap_or(0),
                    is_typedef: false,
                    is_enum: false,
                    is_union: abbrev.tag == 0x17,
                    members: Vec::new(),
                    enumerators: Vec::new(),
                });
                self.type_stack.push(self.types.len() - 1);
                pushed_type = true;
            } else if abbrev.tag == 0x04 {
                // DW_TAG_enumeration_type: enumerator children attach
                // via `type_stack`, like aggregate members.
                self.types.push(PendingType {
                    die_off,
                    name: get_str(0x03).or_else(|| get_str(0x6e)).unwrap_or_default(),
                    specification: get_u64(0x47).map(|v| (v, cu_offset)),
                    abstract_origin: get_u64(0x31).map(|v| (v, cu_offset)),
                    byte_size: get_u64(0x0b).unwrap_or(0),
                    is_typedef: false,
                    is_enum: true,
                    is_union: false,
                    members: Vec::new(),
                    enumerators: Vec::new(),
                });
                self.type_stack.push(self.types.len() - 1);
                pushed_type = true;
            } else if abbrev.tag == 0x16 {
                // DW_TAG_typedef: name + DW_AT_type target, resolved
                // post-walk; typedef DIEs carry no member children.
                self.types.push(PendingType {
                    die_off,
                    name: get_str(0x03).or_else(|| get_str(0x6e)).unwrap_or_default(),
                    specification: get_u64(0x47).map(|v| (v, cu_offset)),
                    abstract_origin: get_u64(0x31).map(|v| (v, cu_offset)),
                    byte_size: get_u64(0x0b).unwrap_or(0),
                    is_typedef: true,
                    is_enum: false,
                    is_union: false,
                    members: Vec::new(),
                    enumerators: Vec::new(),
                });
            } else if abbrev.tag == 0x01 {
                // DW_TAG_array_type: subrange children attach through
                // `array_stack`, element type is DW_AT_type.
                self.array_dims.entry(die_off).or_default();
                self.array_stack.push(die_off);
                pushed_array = true;
            } else if abbrev.tag == 0x15 {
                // DW_TAG_subroutine_type: formal_parameter and
                // unspecified_parameters children attach through
                // `subroutine_stack`; return type is DW_AT_type.
                self.subroutine_params.entry(die_off).or_default();
                self.subroutine_stack.push(die_off);
                pushed_subroutine = true;
            } else if abbrev.tag == 0x0d {
                // DW_TAG_member: attach to the enclosing aggregate.
                // Nameless members (anonymous unions/bitfields) are
                // skipped, but their named children still attach to
                // the aggregate below them, flattened.
                if let (Some(&tidx), Some(name)) = (self.type_stack.last(), get_str(0x03))
                    && self.types[tidx].members.len() < MAX_PENDING_MEMBERS
                {
                    self.types[tidx].members.push(PendingMember {
                        name,
                        type_ref,
                        offset: member_location(&attrs),
                        byte_size: get_u64(0x0b),
                        bit_size: get_u64(0x0d),
                        bit_offset: get_u64(0x0c),
                        data_bit_offset: get_u64(0x6b),
                    });
                }
            } else if abbrev.tag == 0x28 {
                // DW_TAG_enumerator: DW_AT_const_value (0x1c) may be
                // signed or unsigned; absent values continue the
                // previous enumerator's.
                if let (Some(&tidx), Some(name)) = (self.type_stack.last(), get_str(0x03)) {
                    let value = match attrs.get(&0x1c) {
                        Some(AttrVal::Signed(s)) => Some(*s),
                        Some(AttrVal::Unsigned(u)) | Some(AttrVal::Addr(u)) => {
                            i64::try_from(*u).ok()
                        }
                        _ => None,
                    };
                    let pending = &mut self.types[tidx];
                    let value = value.unwrap_or_else(|| {
                        pending
                            .enumerators
                            .last()
                            .map(|(_, v)| v.saturating_add(1))
                            .unwrap_or(0)
                    });
                    pending.enumerators.push((name, value));
                }
            }
            if abbrev.children {
                pos = self.parse_children(
                    pos,
                    table,
                    addr_size,
                    dwarf64,
                    version,
                    this_fn,
                    this_inlined,
                    depth + 1,
                    str_base,
                    addr_base,
                    rnglists_base,
                    ranges_base,
                    loclists_base,
                    cu_base_addr,
                    cu_offset,
                    end,
                    stop_at_depth,
                )?;
            }
            if pushed_type {
                self.type_stack.pop();
            }
            if pushed_array {
                self.array_stack.pop();
            }
            if pushed_subroutine {
                self.subroutine_stack.pop();
            }
            if pushed_frame {
                self.inline_stack.pop();
            }
            if stop_at_depth == Some(depth) {
                return Ok(pos);
            }
        }
    }

    /// Absolute ranges for a DIE's `DW_AT_ranges` (0x55), if any.
    ///
    /// `DW_FORM_rnglistx*` is an index into the CU's `.debug_rnglists`
    /// offsets table at `rnglists_base` (DW_AT_rnglists_base): the list
    /// starts at `rnglists_base + table[index]`. A sec_offset value is
    /// tried relative to that base first (the GCC5 emission fixed by
    /// LLVM D98289) and then as an absolute section offset; a candidate
    /// wins only if it parses strictly to a non-empty list, so both
    /// readings are attempted without guessing. The same pair of
    /// candidates, with `ranges_base` (DW_AT_GNU_ranges_base), is tried
    /// in `.debug_ranges` when no rnglists list resolves (DWARF4).
    /// Unresolvable or empty results yield no ranges, never an error.
    fn resolve_die_ranges(
        &self,
        attrs: &HashMap<u64, AttrVal>,
        addr_size: u8,
        dwarf64: bool,
        rnglists_base: u64,
        ranges_base: u64,
        addr_base: u64,
        cu_base_addr: u64,
    ) -> Vec<(u64, u64)> {
        match attrs.get(&0x55) {
            Some(AttrVal::Rnglistx(index)) => {
                let word = if dwarf64 { 8usize } else { 4usize };
                let Some(table_pos) = index
                    .checked_mul(word as u64)
                    .and_then(|o| rnglists_base.checked_add(o))
                else {
                    return Vec::new();
                };
                let Some(rel) = rng_read_word(self.rnglists, table_pos as usize, word) else {
                    return Vec::new();
                };
                let Some(start) = rnglists_base.checked_add(rel) else {
                    return Vec::new();
                };
                rnglist_entries_at(
                    self.rnglists,
                    start,
                    addr_size,
                    self.addr_tab,
                    addr_base,
                    cu_base_addr,
                )
                .unwrap_or_default()
            }
            Some(AttrVal::Unsigned(value)) | Some(AttrVal::Addr(value)) => {
                let value = *value;
                for start in sec_offset_candidates(value, rnglists_base) {
                    if let Some(entries) = rnglist_entries_at(
                        self.rnglists,
                        start,
                        addr_size,
                        self.addr_tab,
                        addr_base,
                        cu_base_addr,
                    ) {
                        if !entries.is_empty() {
                            return entries;
                        }
                    }
                }
                for start in sec_offset_candidates(value, ranges_base) {
                    if let Some(entries) =
                        ranges_entries_at(self.ranges_tab, start, addr_size, cu_base_addr)
                    {
                        if !entries.is_empty() {
                            return entries;
                        }
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Decoded `DW_AT_location` for a DIE whose attribute value is a
    /// location-list reference: a `DW_FORM_loclistx` index into the
    /// CU's `.debug_loclists` offsets table at `loclists_base`
    /// (DW_AT_loclists_base, 0x8c), or a sec_offset tried relative to
    /// that base then absolute in `.debug_loclists`, then absolute in
    /// `.debug_loc` (DWARF4). The entry covering `pc` wins, then the
    /// list's default location, then its first entry (see
    /// `loclist_location`); unresolvable lists yield `None`.
    #[allow(clippy::too_many_arguments)]
    fn resolve_die_location(
        &self,
        val: &AttrVal,
        addr_size: u8,
        dwarf64: bool,
        loclists_base: u64,
        addr_base: u64,
        cu_base_addr: u64,
        pc: u64,
    ) -> Option<String> {
        let expr = self.die_location_expr(
            val,
            addr_size,
            dwarf64,
            loclists_base,
            addr_base,
            cu_base_addr,
            pc,
        )?;
        decode_location_sized(&expr, addr_size)
    }

    /// Raw `DW_AT_location` expression bytes for a location-list reference
    /// (`.debug_loclists` via `loclistx`/sec_offset, or `.debug_loc`),
    /// evaluated at `pc` with the same entry precedence as
    /// `resolve_die_location`.
    #[allow(clippy::too_many_arguments)]
    fn die_location_expr(
        &self,
        val: &AttrVal,
        addr_size: u8,
        dwarf64: bool,
        loclists_base: u64,
        addr_base: u64,
        cu_base_addr: u64,
        pc: u64,
    ) -> Option<Vec<u8>> {
        let word = if dwarf64 { 8usize } else { 4usize };
        let list = match val {
            AttrVal::Loclistx(index) => {
                let table_pos = loclists_base.checked_add(index.checked_mul(word as u64)?)?;
                let rel = rng_read_word(self.loclists, table_pos as usize, word)?;
                let start = loclists_base.checked_add(rel)?;
                loclist_entries_at(
                    self.loclists,
                    start,
                    addr_size,
                    self.addr_tab,
                    addr_base,
                    cu_base_addr,
                )
            }
            AttrVal::Unsigned(value) => {
                let value = *value;
                let mut found = None;
                for start in sec_offset_candidates(value, loclists_base) {
                    if let Some(list) = loclist_entries_at(
                        self.loclists,
                        start,
                        addr_size,
                        self.addr_tab,
                        addr_base,
                        cu_base_addr,
                    ) {
                        if !list.entries.is_empty() || list.default_location.is_some() {
                            found = Some(list);
                            break;
                        }
                    }
                }
                match found {
                    Some(list) => Some(list),
                    None => debug_loc_entries_at(self.loc_tab, value, addr_size, cu_base_addr),
                }
            }
            _ => None,
        }?;
        loclist_expr(&list, pc, addr_size)
    }

    /// Name of an ancestor subprogram/inlined_subroutine frame, resolving
    /// `DW_AT_abstract_origin` against `die_names` when the DIE carried
    /// no direct `DW_AT_name`.
    fn frame_name(&self, frame: &InlineFrame) -> String {
        if !frame.name.is_empty() {
            return frame.name.clone();
        }
        frame
            .abstract_origin
            .and_then(|origin| {
                self.die_names
                    .get(&frame.cu_offset.saturating_add(origin))
                    .or_else(|| self.die_names.get(&origin))
            })
            .cloned()
            .unwrap_or_default()
    }

    fn ref_key(&self, (value, cu_offset): (u64, u64)) -> Option<u64> {
        for key in [cu_offset.saturating_add(value), value] {
            if self.die_names.contains_key(&key)
                || self.die_tags.contains_key(&key)
                || self.die_type_refs.contains_key(&key)
                || self.die_byte_sizes.contains_key(&key)
                || self.die_encodings.contains_key(&key)
                || self.die_aliases.contains_key(&key)
                || self.array_dims.contains_key(&key)
                || self.subroutine_params.contains_key(&key)
            {
                return Some(key);
            }
        }
        None
    }

    fn name_at(&self, key: u64, depth: usize) -> Option<String> {
        if let Some(name) = self.die_names.get(&key)
            && !name.is_empty()
        {
            return Some(name.clone());
        }
        if depth >= MAX_ALIAS_DEPTH {
            return None;
        }
        for &r in self.die_aliases.get(&key)? {
            if let Some(k) = self.ref_key(r)
                && let Some(name) = self.name_at(k, depth + 1)
                && !name.is_empty()
            {
                return Some(name);
            }
        }
        None
    }

    fn type_ref_at(&self, key: u64, depth: usize) -> Option<(u64, u64)> {
        if let Some(&r) = self.die_type_refs.get(&key) {
            return Some(r);
        }
        if depth >= MAX_ALIAS_DEPTH {
            return None;
        }
        for &r in self.die_aliases.get(&key)? {
            if let Some(k) = self.ref_key(r)
                && let Some(found) = self.type_ref_at(k, depth + 1)
            {
                return Some(found);
            }
        }
        None
    }

    fn byte_size_at(&self, key: u64, depth: usize) -> Option<u64> {
        if let Some(&size) = self.die_byte_sizes.get(&key) {
            return Some(size);
        }
        if depth >= MAX_ALIAS_DEPTH {
            return None;
        }
        for &r in self.die_aliases.get(&key)? {
            if let Some(k) = self.ref_key(r)
                && let Some(size) = self.byte_size_at(k, depth + 1)
            {
                return Some(size);
            }
        }
        None
    }

    fn encoding_at(&self, key: u64, depth: usize) -> Option<u64> {
        if let Some(&enc) = self.die_encodings.get(&key) {
            return Some(enc);
        }
        if depth >= MAX_ALIAS_DEPTH {
            return None;
        }
        for &r in self.die_aliases.get(&key)? {
            if let Some(k) = self.ref_key(r)
                && let Some(enc) = self.encoding_at(k, depth + 1)
            {
                return Some(enc);
            }
        }
        None
    }

    fn array_dims_for(&self, key: u64, depth: usize) -> Vec<Option<u64>> {
        if let Some(dims) = self.array_dims.get(&key) {
            return dims.clone();
        }
        if depth >= MAX_ALIAS_DEPTH {
            return Vec::new();
        }
        if let Some(aliases) = self.die_aliases.get(&key) {
            for &r in aliases {
                if let Some(k) = self.ref_key(r) {
                    let dims = self.array_dims_for(k, depth + 1);
                    if !dims.is_empty() {
                        return dims;
                    }
                }
            }
        }
        Vec::new()
    }

    fn subroutine_params_for(&self, key: u64, depth: usize) -> Option<Vec<Option<(u64, u64)>>> {
        if let Some(params) = self.subroutine_params.get(&key) {
            return Some(params.clone());
        }
        if depth >= MAX_ALIAS_DEPTH {
            return None;
        }
        for &r in self.die_aliases.get(&key)? {
            if let Some(k) = self.ref_key(r)
                && let Some(params) = self.subroutine_params_for(k, depth + 1)
            {
                return Some(params);
            }
        }
        None
    }

    fn subroutine_variadic_for(&self, key: u64, depth: usize) -> bool {
        if self.subroutine_variadic.contains(&key) {
            return true;
        }
        if depth >= MAX_ALIAS_DEPTH {
            return false;
        }
        self.die_aliases.get(&key).is_some_and(|aliases| {
            aliases.iter().any(|&r| {
                self.ref_key(r)
                    .is_some_and(|k| self.subroutine_variadic_for(k, depth + 1))
            })
        })
    }

    fn canonical_key(&self, key: u64, depth: usize) -> u64 {
        if depth >= MAX_TYPE_DEPTH {
            return key;
        }
        let Some(&tag) = self.die_tags.get(&key) else {
            return key;
        };
        if matches!(tag, 0x16 | 0x26 | 0x35 | 0x37 | 0x43 | 0x47)
            && let Some(next) = self.type_ref_at(key, 0).and_then(|r| self.ref_key(r))
            && next != key
        {
            return self.canonical_key(next, depth + 1);
        }
        key
    }

    fn key_byte_size(&self, key: u64) -> u64 {
        self.key_byte_size_at(key, &mut HashSet::new(), 0)
    }

    fn key_byte_size_at(&self, key: u64, seen: &mut HashSet<u64>, depth: usize) -> u64 {
        if depth >= MAX_TYPE_DEPTH || !seen.insert(key) {
            return 0;
        }
        let mut out = self.byte_size_at(key, 0).unwrap_or(0);
        if out == 0 {
            let tag = self.die_tags.get(&key).copied();
            if matches!(
                tag,
                Some(0x01 | 0x10 | 0x16 | 0x26 | 0x35 | 0x37 | 0x42 | 0x43 | 0x47)
            ) && let Some(target) = self.type_ref_at(key, 0).and_then(|r| self.ref_key(r))
            {
                let elem_size = self.key_byte_size_at(target, seen, depth + 1);
                if tag == Some(0x01) {
                    let dims = self.array_dims_for(key, 0);
                    if elem_size > 0 && !dims.is_empty() && dims.iter().all(Option::is_some) {
                        let mut total = elem_size;
                        for dim in dims {
                            total = total.saturating_mul(dim.unwrap_or(0));
                        }
                        out = total;
                    }
                } else {
                    out = elem_size;
                }
            }
        }
        seen.remove(&key);
        out
    }

    fn base_type_name(&self, key: u64) -> String {
        if let Some(name) = self.name_at(key, 0)
            && !name.is_empty()
        {
            return name;
        }
        base_type_from_encoding(
            self.encoding_at(key, 0),
            self.byte_size_at(key, 0).unwrap_or(0),
        )
    }

    /// Display type name for the type DIE at absolute offset `key`.
    /// Named aggregates/enums/base types keep their `DW_AT_name`;
    /// unnamed type constructors synthesize C spellings (pointers,
    /// references, arrays with subrange bounds, qualifiers, function
    /// pointer prototypes); typedefs follow their targets to the
    /// canonical type name. `path` breaks reference cycles and
    /// `depth` caps hostile type chains; unresolvable DIEs yield "".
    fn type_name_at(&self, key: u64, path: &mut HashSet<u64>, depth: usize) -> String {
        if depth >= MAX_TYPE_DEPTH || !path.insert(key) {
            return String::new();
        }
        let out = self.type_name_inner(key, path, depth);
        path.remove(&key);
        out
    }

    fn type_name_inner(&self, key: u64, path: &mut HashSet<u64>, depth: usize) -> String {
        let tag = self.die_tags.get(&key).copied();
        if tag == Some(0x16) {
            // Canonical name through a typedef chain; fall back to the
            // alias name when the target cannot be resolved.
            if let Some(target) = self.type_ref_at(key, 0).and_then(|r| self.ref_key(r)) {
                let name = self.type_name_at(target, path, depth + 1);
                if !name.is_empty() {
                    return name;
                }
            }
            return self.name_at(key, 0).unwrap_or_default();
        }
        if tag == Some(0x24) {
            return self.base_type_name(key);
        }
        if !matches!(
            tag,
            Some(0x01 | 0x0f | 0x10 | 0x15 | 0x1f | 0x26 | 0x35 | 0x37 | 0x42 | 0x43 | 0x47)
        ) && let Some(name) = self.name_at(key, 0)
            && !name.is_empty()
        {
            return name;
        }
        let Some(tag) = tag else {
            return self.name_at(key, 0).unwrap_or_default();
        };
        let elem = |key: u64, path: &mut HashSet<u64>, depth: usize| -> String {
            let name = self
                .type_ref_at(key, 0)
                .and_then(|r| self.ref_key(r))
                .map(|k| self.type_name_at(k, path, depth + 1))
                .unwrap_or_default();
            if name.is_empty() {
                "void".to_string()
            } else {
                name
            }
        };
        match tag {
            0x01 => {
                let base = elem(key, path, depth);
                let dims = self.array_dims_for(key, 0);
                if dims.is_empty() {
                    format!("{base} []")
                } else {
                    let mut out = base;
                    for dim in dims {
                        match dim {
                            Some(n) => out.push_str(&format!(" [{n}]")),
                            None => out.push_str(" []"),
                        }
                    }
                    out
                }
            }
            0x0f | 0x1f => {
                if let Some(target) = self.type_ref_at(key, 0).and_then(|r| self.ref_key(r)) {
                    let canonical = self.canonical_key(target, 0);
                    if self.die_tags.get(&canonical) == Some(&0x15) {
                        return self.function_pointer_name(canonical, path, depth);
                    }
                }
                let base = elem(key, path, depth);
                if base.ends_with('*') || base.ends_with('&') {
                    format!("{base}*")
                } else {
                    format!("{base} *")
                }
            }
            0x10 => format!("{} &", elem(key, path, depth)),
            0x42 => format!("{} &&", elem(key, path, depth)),
            0x15 => self.function_pointer_name(key, path, depth),
            0x26 => format!("const {}", elem(key, path, depth)),
            0x35 => format!("volatile {}", elem(key, path, depth)),
            0x37 => format!("restrict {}", elem(key, path, depth)),
            0x47 => format!("_Atomic {}", elem(key, path, depth)),
            0x43 | 0x48 => elem(key, path, depth),
            _ => self.name_at(key, 0).unwrap_or_default(),
        }
    }

    fn ref_name(&self, r: (u64, u64), path: &mut HashSet<u64>, depth: usize) -> String {
        match self.ref_key(r) {
            Some(key) => self.type_name_at(key, path, depth),
            None => String::new(),
        }
    }

    fn ref_byte_size(&self, r: (u64, u64)) -> u64 {
        self.ref_key(r).map(|k| self.key_byte_size(k)).unwrap_or(0)
    }

    fn subroutine_signature(
        &self,
        key: u64,
        path: &mut HashSet<u64>,
        depth: usize,
    ) -> (String, Vec<String>, bool) {
        let ret = self
            .type_ref_at(key, 0)
            .and_then(|r| self.ref_key(r))
            .map(|k| self.type_name_at(k, path, depth + 1))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "void".to_string());
        let mut params = Vec::new();
        if let Some(list) = self.subroutine_params_for(key, 0) {
            for param in list {
                if let Some(r) = param {
                    let name = self.ref_name(r, path, depth + 1);
                    if !name.is_empty() {
                        params.push(name);
                    }
                }
            }
        }
        let variadic = self.subroutine_variadic_for(key, 0);
        (ret, params, variadic)
    }

    fn function_pointer_name(&self, key: u64, path: &mut HashSet<u64>, depth: usize) -> String {
        let (ret, mut params, variadic) = self.subroutine_signature(key, path, depth);
        if variadic {
            params.push("...".to_string());
        }
        let list = if params.is_empty() {
            "void".to_string()
        } else {
            params.join(", ")
        };
        format!("{ret} (*)({list})")
    }

    /// Name of a pending type: its own `DW_AT_name`, else a name
    /// inherited through `DW_AT_specification` / `DW_AT_abstract_origin`.
    fn pending_name(&self, p: &PendingType) -> String {
        if !p.name.is_empty() {
            return p.name.clone();
        }
        if let Some(name) = self.name_at(p.die_off, 0)
            && !name.is_empty()
        {
            return name;
        }
        p.specification
            .or(p.abstract_origin)
            .and_then(|r| self.ref_key(r))
            .and_then(|k| self.name_at(k, 0))
            .unwrap_or_default()
    }

    /// Follow a typedef chain from absolute offset `start` to the
    /// first non-typedef pending type, if any; cycles yield `None`.
    fn follow_typedefs(&self, start: u64, by_off: &HashMap<u64, usize>) -> Option<u64> {
        let mut cur = start;
        let mut seen = HashSet::new();
        loop {
            if !seen.insert(cur) {
                return None;
            }
            let pending = &self.types[*by_off.get(&cur)?];
            if !pending.is_typedef {
                return Some(cur);
            }
            cur = self.type_ref_at(cur, 0).and_then(|r| self.ref_key(r))?;
        }
    }

    /// Resolve the walked pending types into `LocalType`s plus the
    /// flat `(enumerator name, value)` list. Aggregates/enums are
    /// resolved first so typedefs can copy the size/fields of the
    /// type they alias (following typedef chains); duplicate names
    /// across units keep the first entry, upgraded with fields/size
    /// from a later one when the first has none. Bitfield members
    /// append `:<bit_size>` to their field name (the cheader/PDB
    /// convention; LocalType has no separate bit-width slot) and report
    /// their byte offset.
    fn resolve_types(&self) -> (Vec<crate::model::LocalType>, Vec<(String, i64)>) {
        use crate::model::LocalType;
        let by_off: HashMap<u64, usize> = self
            .types
            .iter()
            .enumerate()
            .map(|(i, t)| (t.die_off, i))
            .collect();
        let mut resolved: HashMap<u64, LocalType> = HashMap::new();
        for p in &self.types {
            if p.is_typedef {
                continue;
            }
            let name = self.pending_name(p);
            if name.is_empty() {
                continue;
            }
            let type_ref = self.type_ref_at(p.die_off, 0);
            let stored_size = if p.byte_size != 0 {
                p.byte_size
            } else {
                self.byte_size_at(p.die_off, 0).unwrap_or(0)
            };
            let ty = if p.is_enum {
                let size = if stored_size != 0 {
                    stored_size
                } else {
                    type_ref.map(|r| self.ref_byte_size(r)).unwrap_or(0)
                };
                let fields = p
                    .enumerators
                    .iter()
                    .map(|(n, _)| (name.clone(), n.clone(), 0usize))
                    .collect();
                LocalType {
                    name,
                    size: size as usize,
                    fields,
                }
            } else {
                let mut fields = Vec::new();
                let mut cursor: u64 = 0;
                let mut union_end: u64 = 0;
                for m in &p.members {
                    let base_ty = m
                        .type_ref
                        .map(|r| self.ref_name(r, &mut HashSet::new(), 0))
                        .unwrap_or_default();
                    let member_size = m
                        .byte_size
                        .unwrap_or_else(|| m.type_ref.map(|r| self.ref_byte_size(r)).unwrap_or(0));
                    let offset = if let Some(bits) = m.bit_size {
                        let storage_bits = member_size.max(1).saturating_mul(8);
                        let abs_bit = if let Some(data_bit_offset) = m.data_bit_offset {
                            data_bit_offset
                        } else if let Some(bit_offset) = m.bit_offset {
                            // DWARF 2-4 counts from the most significant
                            // bit of the storage unit; little-endian
                            // target layout places the field at
                            // storage_bits - bit_offset - bit_size.
                            let base = m.offset.unwrap_or(0).saturating_mul(8);
                            base.saturating_add(
                                storage_bits.saturating_sub(bit_offset.saturating_add(bits)),
                            )
                        } else {
                            let base = m.offset.unwrap_or(if p.is_union { 0 } else { cursor });
                            base.saturating_mul(8)
                        };
                        let byte_off = abs_bit / 8;
                        let end = byte_off.saturating_add(member_size.max(1));
                        if p.is_union {
                            union_end = union_end.max(end);
                        } else {
                            cursor = cursor.max(end);
                        }
                        byte_off
                    } else {
                        let off = m.offset.unwrap_or(if p.is_union { 0 } else { cursor });
                        let end = off.saturating_add(member_size);
                        if p.is_union {
                            union_end = union_end.max(end);
                        } else {
                            cursor = cursor.max(end);
                        }
                        off
                    };
                    let field_name = match m.bit_size {
                        Some(bits) => format!("{}:{bits}", m.name),
                        None => m.name.clone(),
                    };
                    fields.push((base_ty, field_name, offset as usize));
                }
                let size = if stored_size != 0 {
                    stored_size
                } else if p.is_union {
                    union_end
                } else {
                    cursor
                };
                LocalType {
                    name,
                    size: size as usize,
                    fields,
                }
            };
            resolved.insert(p.die_off, ty);
        }
        let mut out: Vec<LocalType> = Vec::new();
        let push_type = |t: LocalType, out: &mut Vec<LocalType>| {
            if let Some(existing) = out.iter_mut().find(|x| x.name == t.name) {
                if existing.size == 0 {
                    existing.size = t.size;
                }
                if existing.fields.is_empty() && !t.fields.is_empty() {
                    existing.fields = t.fields;
                }
            } else {
                out.push(t);
            }
        };
        for p in &self.types {
            if p.is_typedef {
                let name = self.pending_name(p);
                if name.is_empty() {
                    continue;
                }
                let mut size = if p.byte_size != 0 {
                    p.byte_size
                } else {
                    self.byte_size_at(p.die_off, 0).unwrap_or(0)
                };
                let mut fields = Vec::new();
                if let Some(direct) = self.type_ref_at(p.die_off, 0).and_then(|r| self.ref_key(r)) {
                    // Direct target first (a pointer/array DIE carries
                    // its own byte_size), then the end of a typedef
                    // chain (the aliased aggregate/enum).
                    if size == 0 {
                        size = self.key_byte_size(direct);
                    }
                    if let Some(target) = self.follow_typedefs(direct, &by_off) {
                        if size == 0 {
                            size = self.key_byte_size(target);
                            if size == 0 {
                                size = resolved.get(&target).map(|t| t.size as u64).unwrap_or(0);
                            }
                        }
                        if let Some(underlying) = resolved.get(&target) {
                            fields = underlying.fields.clone();
                        }
                    }
                }
                push_type(
                    LocalType {
                        name,
                        size: size as usize,
                        fields,
                    },
                    &mut out,
                );
            } else if let Some(t) = resolved.get(&p.die_off).cloned() {
                // Clone, not remove: a later typedef in walk order
                // may still copy this entry's fields.
                push_type(t, &mut out);
            }
        }
        let mut enumerators: Vec<(String, i64)> = Vec::new();
        for p in &self.types {
            if p.is_enum {
                for (name, value) in &p.enumerators {
                    enumerators.push((name.clone(), *value));
                }
            }
        }
        (out, enumerators)
    }
}

/// Decode `DW_AT_data_member_location` as a constant or a simple
/// location expression (`DW_OP_plus_uconst` and friends; GCC emits a
/// block `DW_OP_plus_uconst 0` for struct members and bitfields).
fn member_location(attrs: &HashMap<u64, AttrVal>) -> Option<u64> {
    match attrs.get(&0x38)? {
        AttrVal::Unsigned(v) | AttrVal::Addr(v) => Some(*v),
        AttrVal::Signed(v) if *v >= 0 => Some(*v as u64),
        AttrVal::Block(bytes) => decode_member_location_expr(bytes),
        _ => None,
    }
}

fn decode_member_location_expr(bytes: &[u8]) -> Option<u64> {
    let mut r = Reader::new(bytes);
    let mut value: u64 = 0;
    let mut any = false;
    while r.pos < bytes.len() {
        let op = r.u8().ok()?;
        let add = match op {
            0x08 => r.u8().ok()? as u64,
            0x09 => r.u16().ok()? as u64,
            0x0a => r.u32().ok()? as u64,
            0x0e => r.u64().ok()?,
            0x10 => r.uleb().ok()?,
            0x11 => u64::try_from(r.sleb().ok()?).ok()?,
            0x23 => r.uleb().ok()?,
            0x30..=0x4f => (op - 0x30) as u64,
            _ => return None,
        };
        value = value.checked_add(add)?;
        any = true;
    }
    any.then_some(value)
}

/// C type spelling for a `DW_TAG_base_type` without `DW_AT_name`,
/// selected by `DW_AT_encoding` and byte size (floats distinguish
/// `float` from `double` by size).
fn base_type_from_encoding(encoding: Option<u64>, size: u64) -> String {
    match encoding {
        Some(0x02) => "bool".to_string(),
        Some(0x03) => match size {
            8 => "double _Complex".to_string(),
            16 => "long double _Complex".to_string(),
            _ => "float _Complex".to_string(),
        },
        Some(0x04) | Some(0x0f) => match size {
            8 => "double".to_string(),
            16 => "long double".to_string(),
            _ => "float".to_string(),
        },
        Some(0x05) => match size {
            1 => "signed char".to_string(),
            2 => "short".to_string(),
            8 => "long".to_string(),
            _ => "int".to_string(),
        },
        Some(0x06) => "signed char".to_string(),
        Some(0x07) => match size {
            1 => "unsigned char".to_string(),
            2 => "unsigned short".to_string(),
            8 => "unsigned long".to_string(),
            _ => "unsigned int".to_string(),
        },
        Some(0x08) => "unsigned char".to_string(),
        Some(0x09) => match size {
            8 => "double _Imaginary".to_string(),
            _ => "float _Imaginary".to_string(),
        },
        _ => match size {
            1 => "char".to_string(),
            2 => "short".to_string(),
            4 => "int".to_string(),
            8 => "long".to_string(),
            _ => String::new(),
        },
    }
}

fn section<'a>(db: &'a crate::model::Database, name: &str) -> &'a [u8] {
    db.debug_sections
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, d)| d.as_slice())
        .unwrap_or(&[])
}

/// Parse `.debug_info` (v2-v5) plus `.debug_line` from a database's debug
/// sections. Returns subprograms, inlined subroutines, and address -> `file:line`.
pub fn parse(
    db: &crate::model::Database,
) -> Result<
    (
        Vec<DwarfFunction>,
        Vec<InlinedFunction>,
        HashMap<u64, String>,
    ),
    String,
> {
    let (functions, inlined, line_info, _producer) = parse_with_producer(db)?;
    Ok((functions, inlined, line_info))
}

/// [`parse_with_producer`] plus the `LocalType`s and enumerators
/// resolved from DWARF type DIEs (structure/class/union members,
/// enumerations, typedefs) during the same walk; see
/// `Parser::resolve_types`.
#[allow(clippy::type_complexity)]
pub fn parse_with_types(
    db: &crate::model::Database,
) -> Result<
    (
        Vec<DwarfFunction>,
        Vec<InlinedFunction>,
        HashMap<u64, String>,
        Option<String>,
        Vec<crate::model::LocalType>,
        Vec<(String, i64)>,
    ),
    String,
> {
    let info = section(db, "debug_info");
    if info.is_empty() {
        return Err("no .debug_info section".to_string());
    }
    let abbrev_bytes = section(db, "debug_abbrev");
    let mut parser = Parser {
        info,
        abbrevs: HashMap::new(),
        strtab: section(db, "debug_str"),
        line_str: section(db, "debug_line_str"),
        str_offsets: section(db, "debug_str_offsets"),
        addr_tab: section(db, "debug_addr"),
        rnglists: section(db, "debug_rnglists"),
        ranges_tab: section(db, "debug_ranges"),
        loclists: section(db, "debug_loclists"),
        loc_tab: section(db, "debug_loc"),
        functions: Vec::new(),
        inlined: Vec::new(),
        inline_stack: Vec::new(),
        pending_inline_parents: Vec::new(),
        pending_inline_args: Vec::new(),
        cu_stmt_list: HashMap::new(),
        die_names: HashMap::new(),
        pending_spec: Vec::new(),
        pending_vars: Vec::new(),
        types: Vec::new(),
        type_stack: Vec::new(),
        die_byte_sizes: HashMap::new(),
        die_type_refs: HashMap::new(),
        die_tags: HashMap::new(),
        die_encodings: HashMap::new(),
        die_aliases: HashMap::new(),
        array_dims: HashMap::new(),
        array_stack: Vec::new(),
        subroutine_params: HashMap::new(),
        subroutine_variadic: HashSet::new(),
        subroutine_stack: Vec::new(),
        producer: None,
        cus: Vec::new(),
    };
    let mut pos = 0usize;
    while pos + 4 <= info.len() {
        let cu_offset = pos as u64;
        let mut r = Reader::at(info, pos);
        let mut unit_len = r.u32()? as u64;
        let dwarf64 = unit_len == 0xffff_ffff;
        if dwarf64 {
            unit_len = r.u64()?;
        }
        let header_len_pos = r.pos;
        let cu_end = header_len_pos
            .saturating_add(usize::try_from(unit_len).unwrap_or(usize::MAX))
            .min(info.len());
        let version = r.u16()?;
        let (addr_size, abbrev_off) = if version >= 5 {
            let unit_type = r.u8()?;
            let addr_size = r.u8()?;
            let abbrev_off = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
            // Skeleton/split units carry an 8-byte dwo_id after
            // abbrev_off; type units carry an 8-byte signature plus an
            // offset-sized type offset.
            match unit_type {
                2 | 6 => {
                    r.bytes(8)?;
                    if dwarf64 {
                        r.u64()?;
                    } else {
                        r.u32()?;
                    }
                }
                4 | 5 => {
                    r.bytes(8)?;
                }
                _ => {}
            }
            (addr_size, abbrev_off)
        } else {
            let abbrev_off = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
            let addr_size = r.u8()?;
            (addr_size, abbrev_off)
        };
        if !parser.abbrevs.contains_key(&abbrev_off) {
            let table = parse_abbrev_table(abbrev_bytes, abbrev_off as usize)?;
            parser.abbrevs.insert(abbrev_off, table);
        }
        let table = parser.abbrevs.get(&abbrev_off).unwrap().clone();
        let mut str_base: u64 = 8;
        let mut addr_base: u64 = 8;
        let mut rnglists_base: u64 = 0;
        let mut ranges_base: u64 = 0;
        let mut loclists_base: u64 = 0;
        let mut cu_base_addr: u64 = 0;
        let die_pos = r.pos;
        parser.parse_children(
            r.pos,
            &table,
            addr_size,
            dwarf64,
            version,
            None,
            None,
            0,
            &mut str_base,
            &mut addr_base,
            &mut rnglists_base,
            &mut ranges_base,
            &mut loclists_base,
            &mut cu_base_addr,
            cu_offset,
            cu_end,
            None,
        )?;
        parser.cus.push(CuContext {
            offset: cu_offset,
            end: cu_end.min(info.len()),
            die_pos,
            version,
            addr_size,
            dwarf64,
            abbrev_off,
            str_base,
            addr_base,
            rnglists_base,
            ranges_base,
            loclists_base,
            cu_base_addr,
        });
        if cu_end <= pos {
            break;
        }
        pos = cu_end;
    }
    // Resolve DW_AT_specification names now that die_names is complete
    // for the walk (before any accelerator merge can renumber
    // functions); spec-only entries that never resolve drop out.
    if !parser.pending_spec.is_empty() {
        let pending = std::mem::take(&mut parser.pending_spec);
        for (idx, spec, cu_offset) in pending {
            let name = parser
                .die_names
                .get(&(cu_offset.saturating_add(spec)))
                .or_else(|| parser.die_names.get(&spec))
                .cloned();
            if let Some(name) = name {
                parser.functions[idx].name = name;
            }
        }
        parser.functions.retain(|f| !f.name.is_empty());
    }
    // .debug_names cross-check (DWARF5 6.1.1.4 / 7.3.2): the CU walk
    // above is authoritative. A subprogram DIE the walk missed is
    // merged by re-parsing just that DIE in its CU's context; see
    // merge_debug_names_entries. Without a CU context the entry is
    // dropped: an accelerator alone carries no address/size.
    let names_section = section(db, "debug_names");
    if !names_section.is_empty() {
        if let Ok(entries) = parse_debug_names_entries(names_section, parser.strtab) {
            merge_debug_names_entries(&mut parser, &entries);
        }
    }
    // .debug_pubnames/.debug_pubtypes (DWARF4 6.1.3, identical layout,
    // one unit per CU): same missed-DIE rule as .debug_names above —
    // the CU walk stays authoritative, a DIE it missed is re-parsed
    // alone in its CU context. See merge_pubnames_entries.
    for pub_section_name in ["debug_pubnames", "debug_pubtypes"] {
        let pub_section = section(db, pub_section_name);
        if !pub_section.is_empty() {
            let entries = parse_pubnames(pub_section, false);
            merge_pubnames_entries(&mut parser, &entries);
        }
    }
    // .gdb_index carries no DIE offsets (only CU indices), so it can
    // only serve as an alternate enumeration when the CU walk found
    // nothing: re-walk the CUs it names, once each.
    if parser.functions.is_empty() && parser.die_names.is_empty() {
        let gdb_section = section(db, "gdb_index");
        if !gdb_section.is_empty() {
            if let Ok(index) = parse_gdb_index(gdb_section) {
                merge_gdb_index_cus(&mut parser, &index);
            }
        }
    }
    let (line_info, line_files) =
        parse_line_programs_with_files(section(db, "debug_line"), parser.strtab, parser.line_str);
    let cu_version: HashMap<u64, u16> = parser.cus.iter().map(|c| (c.offset, c.version)).collect();
    // Resolve enclosing names along the DIE stack (abstract_origin
    // names may live further along in .debug_info than the inline DIE).
    for (idx, frames) in std::mem::take(&mut parser.pending_inline_parents) {
        let chain: Vec<String> = frames
            .iter()
            .map(|f| parser.frame_name(f))
            .filter(|n| !n.is_empty())
            .collect();
        if let Some(inl) = parser.inlined.get_mut(idx) {
            inl.parent_chain = chain;
            inl.parent_name = inl.parent_chain.last().cloned();
        }
    }
    // Resolve inlined parameter names from their abstract DIEs.
    for (idx, origin, value) in std::mem::take(&mut parser.pending_inline_args) {
        let Some(inl) = parser.inlined.get(idx) else {
            continue;
        };
        let name = parser
            .die_names
            .get(&(inl.cu_offset.saturating_add(origin)))
            .or_else(|| parser.die_names.get(&origin));
        if let Some(name) = name
            && !name.is_empty()
            && !inl.arguments.iter().any(|(n, _)| n == name)
        {
            parser.inlined[idx].arguments.push((name.clone(), value));
        }
    }
    // Resolve inlined names and call-site paths from abstract origins
    // and the CU's .debug_line file/directory table.
    for inl in &mut parser.inlined {
        if inl.name.is_empty() {
            if let Some(origin) = inl.abstract_origin {
                // Try CU-relative (common) then absolute (DW_FORM_ref_addr).
                let name = parser
                    .die_names
                    .get(&(inl.cu_offset + origin))
                    .or_else(|| parser.die_names.get(&origin));
                if let Some(name) = name {
                    inl.name = name.clone();
                }
            }
            if inl.name.is_empty() {
                inl.name = inl.parent_name.clone().unwrap_or_default();
            }
        }
        if inl.name.is_empty() {
            inl.name = "<inlined>".to_string();
        }
        if let Some(call_file) = inl.call_file {
            let version = cu_version.get(&inl.cu_offset).copied();
            if let Some(table) = parser
                .cu_stmt_list
                .get(&inl.cu_offset)
                .and_then(|stmt| *stmt)
                .and_then(|off| line_files.get(&off))
            {
                inl.call_path =
                    resolve_call_file_path(table, version.unwrap_or(table.version), call_file);
            }
        }
    }
    // Resolve variables/parameters and their types now that the whole
    // type-reference graph (including forward-declared structs and
    // abstract_origin/specification aliases) has been walked.
    for pv in std::mem::take(&mut parser.pending_vars) {
        let origin_key = pv.origin.and_then(|r| parser.ref_key(r));
        let name = if !pv.name.is_empty() {
            pv.name
        } else {
            origin_key
                .and_then(|k| parser.name_at(k, 0))
                .unwrap_or_default()
        };
        if name.is_empty() {
            continue;
        }
        let type_ref = pv
            .type_ref
            .or_else(|| origin_key.and_then(|k| parser.type_ref_at(k, 0)));
        let ty = type_ref
            .map(|r| parser.ref_name(r, &mut HashSet::new(), 0))
            .unwrap_or_default();
        let func = &mut parser.functions[pv.fidx];
        let names = if pv.is_param {
            &mut func.params
        } else {
            &mut func.locals
        };
        if !names.contains(&name) {
            names.push(name.clone());
        }
        if let Some(location) = pv.location {
            let locations = if pv.is_param {
                &mut func.param_locations
            } else {
                &mut func.local_locations
            };
            if !locations.iter().any(|(n, _)| *n == name) {
                locations.push((name.clone(), location));
            }
        }
        if !ty.is_empty() && !func.var_types.iter().any(|(n, _)| *n == name) {
            func.var_types.push((name, ty));
        }
    }
    let (local_types, enumerators) = parser.resolve_types();
    Ok((
        parser.functions,
        parser.inlined,
        line_info,
        parser.producer,
        local_types,
        enumerators,
    ))
}

/// [`parse`] plus the first non-empty CU `DW_AT_producer` captured by
/// the DIE walk (verbatim, e.g. `GNU C17 13.3.0 -mtune=generic ...`),
/// or `None` when no CU carries a usable producer string. The type
/// DIE results of [`parse_with_types`] are discarded here.
pub fn parse_with_producer(
    db: &crate::model::Database,
) -> Result<
    (
        Vec<DwarfFunction>,
        Vec<InlinedFunction>,
        HashMap<u64, String>,
        Option<String>,
    ),
    String,
> {
    let (functions, inlined, line_info, producer, _, _) = parse_with_types(db)?;
    Ok((functions, inlined, line_info, producer))
}

/// First non-empty CU `DW_AT_producer` (0x25) in the database's
/// DWARF, verbatim (e.g. `GNU C17 13.3.0 -mtune=generic ...`); `None`
/// when the walk fails or no CU carries a string-form producer.
pub fn dwarf_producer(db: &crate::model::Database) -> Option<String> {
    match parse_with_producer(db) {
        Ok((_, _, _, producer)) => producer,
        Err(_) => None,
    }
}

/// Whether `compiler` is absent or a generic guess a verbatim DWARF
/// producer may replace: none/empty, `unknown`, `generic`, or an
/// `...(inferred)` guess (the `guess_compiler` forms in
/// `formats::`, and the loader string-signature forms, which may
/// carry a trailing C++ annotation). A specific loader-set value
/// (e.g. from the ELF `.comment` section) is not generic and wins.
fn producer_may_replace_compiler(compiler: Option<&str>) -> bool {
    match compiler {
        None => true,
        Some(c) => {
            let c = c.trim();
            c.is_empty()
                || c.eq_ignore_ascii_case("unknown")
                || c.eq_ignore_ascii_case("generic")
                || c.contains("(inferred)")
                // Generic C++ annotations from the ELF loader/finalize
                // name a language, not a compiler version.
                || c == "C++ (libstdc++/EH symbols detected)"
                || c == "C++ (mangled symbols)"
        }
    }
}

/// The `db.compiler` form of a DWARF producer: verbatim, except
/// rustc's `clang LLVM (rustc version X (hash))` producer, whose
/// compiler is rustc itself.
fn producer_compiler_id(producer: &str) -> String {
    if let Some(pos) = producer.find("(rustc version ") {
        let inner = &producer[pos + 1..];
        return inner.strip_suffix(')').unwrap_or(inner).to_string();
    }
    producer.to_string()
}

/// Surface the DWARF `DW_AT_producer` on the existing database
/// channels: appends `[DWARF] producer: <verbatim>` to
/// `db.load_messages` (skipping a duplicate) and sets `db.compiler`
/// to the producer only when it is currently `None`/generic (see
/// `producer_may_replace_compiler`); a specific loader-set compiler
/// stays, with the producer still logged. Returns the lines pushed.
/// Silent when there is no producer. Follows [`apply_debug_macro`]:
/// re-walks the DWARF through [`parse_with_producer`].
///
/// Wire-in for `symbols::apply`, alongside the DWARF block (next to
/// `apply_debug_macro`): `msgs.extend(dwarf::apply_dwarf_producer(db));`
pub fn apply_dwarf_producer(db: &mut crate::model::Database) -> Vec<String> {
    let Some(producer) = dwarf_producer(db).filter(|p| !p.is_empty()) else {
        return Vec::new();
    };
    let may_replace = producer_may_replace_compiler(db.compiler.as_deref());
    let msg = format!("[DWARF] producer: {producer}");
    let mut pushed = Vec::new();
    if !db.load_messages.contains(&msg) {
        db.load_messages.push(msg.clone());
        pushed.push(msg);
    }
    if may_replace {
        db.compiler = Some(producer_compiler_id(&producer));
    }
    // Explicit assembler evidence in the producer (e.g. `-integrated-as`
    // or `-fno-integrated-as`) beats a compiler-correlated `(inferred)`
    // assembler, but never overrides an explicit loader-set banner.
    if producer_may_replace_assembler(db.assembler.as_deref())
        && let Some(a) = crate::formats::assembler::assembler_from_producer(&producer)
    {
        db.assembler = Some(a);
    }
    pushed
}

fn producer_may_replace_assembler(assembler: Option<&str>) -> bool {
    match assembler {
        None => true,
        Some(a) => {
            let a = a.trim();
            a.is_empty() || a.eq_ignore_ascii_case("unknown") || a.contains("(inferred)")
        }
    }
}

/// DWARF register numbers on x86-64 (AMD64 ABI), for `DW_AT_frame_base`
/// and CFA rules.
const X86_64_DWARF_REGS: [&str; 17] = [
    "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "rip",
];

pub fn x86_64_dwarf_reg_name(n: u64) -> Option<&'static str> {
    X86_64_DWARF_REGS.get(n as usize).copied()
}

const DW_EH_PE_OMIT: u8 = 0x00;
const DW_EH_PE_PCREL: u8 = 0x10;
const DW_EH_PE_ALIGNED: u8 = 0x50;

fn eh_decode(r: &mut Reader, enc: u8, pc: u64, addr_size: u8) -> Option<u64> {
    // Encoding 0x00 is `absptr` for FDE pointers and `omit` only
    // for optional augmentation pointer fields.
    let format = enc & 0x0f;
    let application = enc & 0x70;
    if application == DW_EH_PE_ALIGNED {
        let align = (addr_size as usize).max(1);
        let rem = r.pos % align;
        if rem != 0 {
            r.bytes(align - rem).ok()?;
        }
    }
    let raw: u64 = match format {
        0x00 => {
            let b = r.bytes(addr_size as usize).ok()?;
            let mut v = 0u64;
            for (i, x) in b.iter().enumerate() {
                v |= (*x as u64) << (8 * i);
            }
            v
        }
        0x01 => r.uleb().ok()?,
        0x02 => r.u16().ok()? as u64,
        0x03 => r.u32().ok()? as u64,
        0x04 => r.u64().ok()?,
        0x09 => r.sleb().ok()? as u64,
        0x0a => r.u16().ok()? as i16 as i64 as u64,
        0x0b => r.u32().ok()? as i32 as i64 as u64,
        0x0c => r.u64().ok()?,
        _ => return None,
    };
    let base = match application {
        0x00 => 0,
        DW_EH_PE_PCREL => pc,
        0x20 | 0x30 | 0x40 | DW_EH_PE_ALIGNED => 0,
        _ => return None,
    };
    Some(base.wrapping_add(raw))
}

struct CfRecord {
    start: usize,
    end: usize,
    len_field: usize,
    cie_id_pos: usize,
    cie_id: u64,
    dwarf64: bool,
}

fn cf_records(bytes: &[u8]) -> Vec<CfRecord> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        let first = match Reader::at(bytes, pos).u32() {
            Ok(v) => v,
            Err(_) => break,
        };
        let dwarf64 = first == 0xffff_ffff;
        let (len_field, len) = if dwarf64 {
            let Ok(v) = Reader::at(bytes, pos + 4).u64() else {
                break;
            };
            (12usize, v)
        } else {
            (4usize, first as u64)
        };
        let cie_id_pos = pos + len_field;
        let id_size = if dwarf64 { 8 } else { 4 };
        // `len` covers everything after the initial length field,
        // including the CIE id / CIE pointer field.
        let Some(end) = len
            .checked_add(len_field as u64)
            .and_then(|t| usize::try_from(t).ok())
            .and_then(|size| pos.checked_add(size))
            .filter(|&e| e <= bytes.len() && e > pos)
        else {
            break;
        };
        let mut rr = Reader::at(bytes, cie_id_pos);
        let cie_id = if dwarf64 {
            rr.u64().unwrap_or(u64::MAX)
        } else {
            rr.u32().unwrap_or(u32::MAX) as u64
        };
        out.push(CfRecord {
            start: pos,
            end,
            len_field,
            cie_id_pos,
            cie_id,
            dwarf64,
        });
        pos = end;
    }
    out
}

struct CfiCie {
    code_align: u64,
    data_align: i64,
    addr_size: u8,
    fde_enc: u8,
    has_z: bool,
    instr_start: usize,
    instr_end: usize,
}

fn parse_cfi_cie(bytes: &[u8], rec: &CfRecord, addr_size: u8, base: u64) -> Option<CfiCie> {
    let mut r = Reader::at(bytes, rec.cie_id_pos + if rec.dwarf64 { 8 } else { 4 });
    let version = r.u8().ok()?;
    if !matches!(version, 1 | 3 | 4) {
        return None;
    }
    let aug = r.cstr().ok()?;
    let mut cie_addr_size = addr_size;
    if version == 4 {
        let s = r.u8().ok()?;
        r.u8().ok()?; // segment selector size
        if s == 4 || s == 8 {
            cie_addr_size = s;
        }
    }
    let code_align = r.uleb().ok()?;
    let data_align = r.sleb().ok()?;
    if version == 1 {
        r.u8().ok()?;
    } else {
        r.uleb().ok()?; // return address register
    }
    let mut fde_enc = 0x00; // absptr by default
    let has_z = aug.starts_with('z');
    if has_z {
        let aug_len = r.uleb().ok()? as usize;
        // In .eh_frame a CIE's augmentation length covers both the
        // augmentation data and the initial instructions.
        r.pos.checked_add(aug_len).filter(|&e| e <= rec.end)?;
        for ch in aug[1..].bytes() {
            match ch {
                b'R' => fde_enc = r.u8().ok()?,
                b'L' => {
                    r.u8().ok()?;
                }
                b'P' => {
                    let enc = r.u8().ok()?;
                    if enc != DW_EH_PE_OMIT {
                        let pc = base.wrapping_add(r.pos as u64);
                        eh_decode(&mut r, enc, pc, cie_addr_size)?;
                    }
                }
                b'S' | b'B' | b'G' => {}
                _ => return None,
            }
        }
    }
    Some(CfiCie {
        code_align,
        data_align,
        addr_size: cie_addr_size,
        fde_enc,
        has_z,
        instr_start: r.pos,
        instr_end: rec.end,
    })
}

/// CFA rule `(DWARF register number, offset)` at `target` from one
/// `.eh_frame` / `.debug_frame` section, or `None` when no usable rule
/// covers that address.
fn cfa_rule_in_section(
    bytes: &[u8],
    debug_frame: bool,
    target: u64,
    addr_size: u8,
    base: u64,
) -> Option<(u64, i64)> {
    let recs = cf_records(bytes);
    let mut cies: HashMap<usize, CfiCie> = HashMap::new();
    for rec in &recs {
        let is_cie = if debug_frame {
            rec.cie_id == u32::MAX as u64 || (!rec.dwarf64 && rec.cie_id == u64::MAX)
        } else {
            rec.cie_id == 0
        };
        if is_cie {
            if let Some(cie) = parse_cfi_cie(bytes, rec, addr_size, base) {
                cies.insert(rec.start, cie);
            }
        }
    }
    for rec in &recs {
        let is_cie = if debug_frame {
            rec.cie_id == u32::MAX as u64 || (!rec.dwarf64 && rec.cie_id == u64::MAX)
        } else {
            rec.cie_id == 0
        };
        if is_cie {
            continue;
        }
        // In .eh_frame the CIE pointer counts back from its own field;
        // some producers / hand-built tables count from the record start.
        let candidates = if debug_frame {
            vec![rec.cie_id as usize]
        } else {
            [
                rec.cie_id_pos.checked_sub(rec.cie_id as usize),
                rec.start.checked_sub(rec.cie_id as usize),
            ]
            .into_iter()
            .flatten()
            .collect()
        };
        let Some(cie) = candidates.into_iter().find_map(|off| cies.get(&off)) else {
            continue;
        };
        let mut r = Reader::at(bytes, rec.cie_id_pos + if rec.dwarf64 { 8 } else { 4 });
        let pc = base.wrapping_add(r.pos as u64);
        let Some(start) = eh_decode(&mut r, cie.fde_enc, pc, cie.addr_size) else {
            continue;
        };
        let Some(range) = eh_decode(&mut r, cie.fde_enc & 0x0f, 0, cie.addr_size) else {
            continue;
        };
        if target < start || target >= start.wrapping_add(range) {
            continue;
        }
        if cie.has_z {
            let aug_len = r.uleb().ok()? as usize;
            r.bytes(aug_len).ok()?;
        }
        let mut instr = bytes[cie.instr_start..cie.instr_end].to_vec();
        instr.extend_from_slice(&bytes[r.pos..rec.end]);
        return interpret_cfi(&instr, cie, start, target, cie.addr_size);
    }
    None
}

fn skip_factored(r: &mut Reader, data_align: i64) -> Option<()> {
    let _ = r.uleb().ok()?;
    let _ = data_align;
    Some(())
}

fn interpret_cfi(
    instr: &[u8],
    cie: &CfiCie,
    start: u64,
    target: u64,
    addr_size: u8,
) -> Option<(u64, i64)> {
    let mut loc = start;
    let mut cfa: Option<(u64, i64)> = None;
    let mut saved: Vec<(Option<(u64, i64)>, u64)> = Vec::new();
    let mut pos = 0usize;
    for _ in 0..10_000 {
        if pos >= instr.len() {
            break;
        }
        let mut r = Reader::at(instr, pos);
        let op = r.u8().ok()?;
        match op {
            0x40..=0x7f => loc = loc.saturating_add((op & 0x3f) as u64 * cie.code_align),
            0x80..=0xbf => skip_factored(&mut r, cie.data_align)?,
            0xc0..=0xff => {}
            0x00 => {}
            0x01 => loc = r.addr(addr_size).ok()?,
            0x02 => loc = loc.saturating_add(r.u8().ok()? as u64 * cie.code_align),
            0x03 => loc = loc.saturating_add(r.u16().ok()? as u64 * cie.code_align),
            0x04 => loc = loc.saturating_add(r.u32().ok()? as u64 * cie.code_align),
            0x05 => {
                r.uleb().ok()?;
                skip_factored(&mut r, cie.data_align)?;
            }
            0x06 | 0x07 | 0x08 | 0x2e => {
                r.uleb().ok()?;
            }
            0x09 | 0x2f => {
                r.uleb().ok()?;
                r.uleb().ok()?;
            }
            0x0a => saved.push((cfa, loc)),
            0x0b => {
                if let Some((prev_cfa, prev_loc)) = saved.pop() {
                    cfa = prev_cfa;
                    loc = prev_loc;
                }
            }
            0x0c => {
                let reg = r.uleb().ok()?;
                let off = r.uleb().ok()? as i64;
                cfa = Some((reg, off));
            }
            0x0d => {
                let reg = r.uleb().ok()?;
                cfa = Some((reg, cfa.map(|(_, o)| o).unwrap_or(0)));
            }
            0x0e => {
                let off = r.uleb().ok()? as i64;
                cfa = Some((cfa.map(|(reg, _)| reg).unwrap_or(7), off));
            }
            0x0f => {
                let n = r.uleb().ok()? as usize;
                r.bytes(n).ok()?;
                cfa = None;
            }
            0x10 | 0x14 | 0x15 | 0x16 => {
                r.uleb().ok()?;
                let n = r.uleb().ok()? as usize;
                r.bytes(n).ok()?;
            }
            0x11 | 0x12 | 0x13 => {
                if op != 0x13 {
                    r.uleb().ok()?;
                }
                let _ = r.sleb().ok()?;
                if op == 0x12 {
                    cfa = cfa.map(|(reg, _)| (reg, 0));
                }
            }
            0x2d => {}
            _ => break,
        }
        pos = r.pos;
        if loc > target {
            break;
        }
    }
    cfa
}

/// Locate a section's loaded virtual address by matching its first
/// bytes inside the database's PT_LOAD segments, so pcrel-encoded FDE
/// initial locations can be resolved without section-header addresses.
fn section_load_base(db: &Database, bytes: &[u8]) -> u64 {
    if bytes.len() < 8 {
        return 0;
    }
    let probe = &bytes[..8.min(bytes.len())];
    for seg in &db.segments {
        if seg.data.len() >= probe.len() && seg.data.len() <= 64 * 1024 * 1024 {
            if let Some(off) = seg.data.windows(probe.len()).position(|w| w == probe) {
                return seg.addr.wrapping_add(off as u64);
            }
        }
    }
    0
}

/// CFA rule `(DWARF register number, offset)` covering `pc`, from
/// `.eh_frame` or `.debug_frame`.
pub fn cfa_rule_at(db: &Database, pc: u64, addr_size: u8) -> Option<(u64, i64)> {
    for name in ["eh_frame", "debug_eh_frame", "debug_frame"] {
        let bytes = section(db, name);
        if bytes.len() < 8 {
            continue;
        }
        let base = section_load_base(db, bytes);
        if let Some(rule) = cfa_rule_in_section(bytes, name == "debug_frame", pc, addr_size, base) {
            return Some(rule);
        }
    }
    None
}

/// Resolve one subprogram's `DW_AT_frame_base` into a canonical
/// `(register, offset)` pair; `fbreg` displacements are relative to it.
pub fn resolve_frame_base(
    db: &Database,
    expr: Option<&str>,
    addr: u64,
    addr_size: u8,
) -> Option<(String, i64)> {
    let expr = expr?;
    if expr == "call_frame_cfa" {
        // `fbreg` locals live in the body, not at the entry PC,
        // where the CFA rule still describes the caller's frame
        // (rsp-based). A rbp-frame prologue switches the CFA to
        // rbp-relative within the first few instructions
        // (`push rbp; mov rbp, rsp` -> CFA = rbp+16); probe just
        // inside the function and prefer that rule so fbreg
        // displacements resolve against the frame the locals are
        // actually addressed from. No rbp rule this close in:
        // keep the entry rule.
        let mut entry = cfa_rule_at(db, addr, addr_size);
        for delta in [4u64, 8, 12, 16, 24, 32] {
            if let Some(rule) = cfa_rule_at(db, addr + delta, addr_size) {
                if x86_64_dwarf_reg_name(rule.0) == Some("rbp") {
                    return Some(("rbp".to_string(), rule.1));
                }
                if entry.is_none() {
                    entry = Some(rule);
                }
            }
        }
        let (reg, off) = entry?;
        return Some((x86_64_dwarf_reg_name(reg)?.to_string(), off));
    }
    if let Some(rest) = expr.strip_prefix("breg") {
        let digits: usize = rest
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .map(|c| c.len_utf8())
            .sum();
        if digits > 0 {
            if let (Ok(n), Ok(d)) = (rest[..digits].parse::<u64>(), rest[digits..].parse::<i64>()) {
                return Some((x86_64_dwarf_reg_name(n)?.to_string(), d));
            }
        }
    } else if let Some(rest) = expr.strip_prefix("reg") {
        if let Ok(n) = rest.parse::<u64>() {
            return Some((x86_64_dwarf_reg_name(n)?.to_string(), 0));
        }
    }
    None
}

fn parse_line_programs(bytes: &[u8], strtab: &[u8], line_str: &[u8]) -> HashMap<u64, String> {
    parse_line_programs_with_files(bytes, strtab, line_str).0
}

/// Parse `.debug_line` into address -> `file:line` plus each unit's
/// file/directory table (keyed by unit offset) for `DW_AT_call_file`.
fn parse_line_programs_with_files(
    bytes: &[u8],
    strtab: &[u8],
    line_str: &[u8],
) -> (HashMap<u64, String>, HashMap<u64, LineFileTable>) {
    let mut out: HashMap<u64, String> = HashMap::new();
    let mut file_tables: HashMap<u64, LineFileTable> = HashMap::new();
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        let mut r = Reader::at(bytes, pos);
        let Ok(raw_len) = r.u32() else { break };
        let dwarf64 = raw_len == 0xffff_ffff;
        let unit_len: u64 = if dwarf64 {
            match r.u64() {
                Ok(v) => v,
                Err(_) => break,
            }
        } else {
            raw_len as u64
        };
        let cu_end = u64::try_from(r.pos)
            .unwrap_or(u64::MAX)
            .saturating_add(unit_len)
            .min(bytes.len() as u64) as usize;
        let Ok(version) = r.u16() else { break };
        let (
            addr_size,
            directories,
            mut files,
            file_fmts,
            min_inst,
            line_base,
            line_range,
            opcode_base,
        ) = match parse_line_header(&mut r, version, dwarf64, strtab, line_str) {
            Ok(h) => h,
            Err(_) => break,
        };
        file_tables.insert(
            pos as u64,
            LineFileTable {
                version,
                directories: directories.clone(),
                files: files.clone(),
            },
        );
        let (mut addr, mut file, mut line) = (0u64, 1u64, 1i64);
        let mut steps = 0usize;
        'line_prog: while r.pos < cu_end && steps < 2_000_000 {
            steps += 1;
            let Ok(op) = r.u8() else { break };
            if op == 0 {
                let Ok(len) = r.uleb() else { break };
                let end = r
                    .pos
                    .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
                    .min(cu_end);
                let Ok(sub) = r.u8() else { break };
                match sub {
                    1 => {
                        emit_line(&mut out, addr, file, line, &directories, &files, version);
                        addr = 0;
                        line = 1;
                        file = 1;
                    }
                    2 => {
                        addr = match r.addr(addr_size) {
                            Ok(a) => a,
                            Err(_) => break,
                        };
                    }
                    3 => {
                        // DW_LNE_define_file appends one entry to
                        // the file table. Before DWARF5 the operand
                        // is a name C-string plus directory index,
                        // mtime and size ULEBs; in DWARF5 (where the
                        // opcode is deprecated/reserved) an entry
                        // carrying the header's file-entry
                        // descriptors is read as a header entry is,
                        // falling back to the legacy operand when
                        // no descriptors are present. An operand
                        // that overruns the extended instruction
                        // (or the section) aborts this program,
                        // like a truncated set_address.
                        let entry = if version >= 5 && !file_fmts.is_empty() {
                            let mut name = String::new();
                            let mut diridx = 0u64;
                            for (content, form) in &file_fmts {
                                let mut v =
                                    line_header_value(&mut r, *form, dwarf64, strtab, line_str);
                                match content {
                                    1 => name = v.take().unwrap_or_default(),
                                    2 => {
                                        diridx = v
                                            .as_deref()
                                            .and_then(|s| s.parse::<u64>().ok())
                                            .unwrap_or(0)
                                    }
                                    _ => {}
                                }
                            }
                            (name, diridx)
                        } else {
                            let name = match r.cstr() {
                                Ok(n) if r.pos <= end => n,
                                _ => break 'line_prog,
                            };
                            let diridx = match r.uleb() {
                                Ok(n) if r.pos <= end => n,
                                _ => break 'line_prog,
                            };
                            for _ in 0..2 {
                                match r.uleb() {
                                    Ok(_) if r.pos <= end => {}
                                    _ => break 'line_prog,
                                }
                            }
                            (name, diridx)
                        };
                        if r.pos > end {
                            break 'line_prog;
                        }
                        files.push(entry);
                    }
                    _ => {}
                }
                r.pos = end;
                continue;
            }
            match op {
                1 => emit_line(&mut out, addr, file, line, &directories, &files, version),
                2 => match r.uleb() {
                    Ok(n) => addr = addr.saturating_add(n.saturating_mul(min_inst)),
                    Err(_) => break,
                },
                3 => match r.sleb() {
                    Ok(n) => line = line.saturating_add(n),
                    Err(_) => break,
                },
                4 => match r.uleb() {
                    Ok(n) => file = n,
                    Err(_) => break,
                },
                5 => {
                    let _ = r.uleb();
                }
                6 | 7 | 10 | 11 => {
                    // DW_LNS_negate_stmt / set_basic_block / set_prologue_end /
                    // set_epilogue_begin: no operands, no address/line effect.
                }
                8 => {
                    // DW_LNS_const_add_pc.
                    if line_range > 0 && opcode_base < 255 {
                        addr = addr.saturating_add(
                            ((255u64 - opcode_base as u64) / line_range).saturating_mul(min_inst),
                        );
                    }
                }
                9 => match r.u16() {
                    // DW_LNS_fixed_advance_pc.
                    Ok(n) => addr = addr.saturating_add(n as u64),
                    Err(_) => break,
                },
                12 => {
                    // DW_LNS_set_isa: ULEB128 operand, consumed and ignored.
                    let _ = r.uleb();
                }
                _ => {
                    if op >= opcode_base && line_range > 0 {
                        let adj = (op - opcode_base) as u64;
                        addr = addr.saturating_add((adj / line_range).saturating_mul(min_inst));
                        line = line
                            .saturating_add(line_base)
                            .saturating_add((adj % line_range) as i64);
                        emit_line(&mut out, addr, file, line, &directories, &files, version);
                    } else {
                        break;
                    }
                }
            }
        }
        if cu_end <= pos {
            break;
        }
        pos = cu_end;
        let _ = (strtab, line_str);
    }
    (out, file_tables)
}

/// Join one `.debug_line` file-table entry with its directory path, the
/// shared path resolution used by both `emit_line` and `DW_AT_call_file`.
fn join_line_path(
    directories: &[String],
    files: &[(String, u64)],
    index: usize,
    version: u16,
) -> Option<String> {
    let (name, dir) = files.get(index)?;
    if name.is_empty() {
        return None;
    }
    let dirpath = if version >= 5 {
        // GCC's v5 directory table starts with the compilation
        // directory at index 0, so dir_index N names directories[N].
        // Fall back to N-1 for producers that omit that leading entry.
        directories
            .get(*dir as usize)
            .or_else(|| {
                (*dir > 0)
                    .then(|| directories.get((*dir - 1) as usize))
                    .flatten()
            })
            .cloned()
            .unwrap_or_default()
    } else if *dir == 0 && !directories.is_empty() {
        directories[0].clone()
    } else {
        directories
            .get((*dir as usize).saturating_sub(if directories.is_empty() { 0 } else { 1 }))
            .cloned()
            .unwrap_or_default()
    };
    Some(if dirpath.is_empty() || name.starts_with('/') {
        name.clone()
    } else if dirpath.ends_with('/') {
        format!("{dirpath}{name}")
    } else {
        format!("{dirpath}/{name}")
    })
}

/// Resolve `DW_AT_call_file` (v2-v4 1-based, v5 0-based) against the
/// CU's `.debug_line` file table, falling back to the other convention
/// when the spec-conformant index is out of range.
fn resolve_call_file_path(table: &LineFileTable, cu_version: u16, file: u64) -> Option<String> {
    let file = file as usize;
    let (primary, alternate) = if cu_version >= 5 {
        (Some(file), file.checked_sub(1))
    } else {
        (file.checked_sub(1), Some(file))
    };
    primary
        .and_then(|i| join_line_path(&table.directories, &table.files, i, table.version))
        .or_else(|| {
            alternate
                .and_then(|i| join_line_path(&table.directories, &table.files, i, table.version))
        })
}

fn emit_line(
    out: &mut HashMap<u64, String>,
    addr: u64,
    file: u64,
    line: i64,
    directories: &[String],
    files: &[(String, u64)],
    version: u16,
) {
    if addr == 0 || out.len() >= 500_000 {
        return;
    }
    let Some(path) = join_line_path(directories, files, file.saturating_sub(1) as usize, version)
    else {
        return;
    };
    out.entry(addr)
        .or_insert_with(|| format!("{}:{}", path, line.max(0)));
}

fn parse_line_header(
    r: &mut Reader,
    version: u16,
    dwarf64: bool,
    strtab: &[u8],
    line_str: &[u8],
) -> Result<
    (
        u8,
        Vec<String>,
        Vec<(String, u64)>,
        Vec<(u64, u64)>,
        u64,
        i64,
        u64,
        u8,
    ),
    String,
> {
    if version >= 5 {
        let addr_size = r.u8()?;
        r.u8()?; // segment selector size
        let _header_len = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
        let min_inst = r.u8()? as u64;
        r.u8()?; // max ops per instruction
        r.u8()?; // default is_stmt
        let line_base = r.u8()? as i8 as i64;
        let line_range = r.u8()? as u64;
        let opcode_base = r.u8()?;
        r.bytes((opcode_base.saturating_sub(1)) as usize)?;
        // Directory table.
        let dir_fmt_count = r.u8()? as usize;
        let mut dir_fmts = Vec::new();
        for _ in 0..dir_fmt_count {
            dir_fmts.push((r.uleb()?, r.uleb()?));
        }
        let dir_count = r.uleb()? as usize;
        let mut directories = Vec::new();
        for _ in 0..dir_count.min(100_000) {
            let mut path = String::new();
            for (content, form) in &dir_fmts {
                let mut dummy = line_header_value(r, *form, dwarf64, strtab, line_str);
                if *content == 1 {
                    path = dummy.take().unwrap_or_default();
                }
            }
            directories.push(path);
        }
        let file_fmt_count = r.u8()? as usize;
        let mut file_fmts = Vec::new();
        for _ in 0..file_fmt_count {
            file_fmts.push((r.uleb()?, r.uleb()?));
        }
        let file_count = r.uleb()? as usize;
        let mut files = Vec::new();
        for _ in 0..file_count.min(100_000) {
            let mut name = String::new();
            let mut diridx = 0u64;
            for (content, form) in &file_fmts {
                let mut v = line_header_value(r, *form, dwarf64, strtab, line_str);
                match content {
                    1 => name = v.take().unwrap_or_default(),
                    2 => {
                        // dir index was parsed as a number into the string slot
                        // only for string forms; numeric forms return via value.
                        diridx = match &v {
                            Some(s) => s.parse().unwrap_or(0),
                            None => 0,
                        };
                    }
                    _ => {}
                }
                let _ = &v;
            }
            files.push((name, diridx));
        }
        Ok((
            addr_size,
            directories,
            files,
            file_fmts,
            min_inst,
            line_base,
            line_range,
            opcode_base,
        ))
    } else {
        let _header_len = if dwarf64 { r.u64()? } else { r.u32()? as u64 };
        let min_inst = r.u8()? as u64;
        if version >= 4 {
            r.u8()?;
        }
        r.u8()?;
        let line_base = r.u8()? as i8 as i64;
        let line_range = r.u8()? as u64;
        let opcode_base = r.u8()?;
        r.bytes((opcode_base.saturating_sub(1)) as usize)?;
        let mut directories = vec![String::new()];
        loop {
            let d = r.cstr()?;
            if d.is_empty() {
                break;
            }
            directories.push(d);
        }
        let mut files = Vec::new();
        loop {
            let name = r.cstr()?;
            if name.is_empty() {
                break;
            }
            let diridx = r.uleb()?;
            r.uleb()?;
            r.uleb()?;
            files.push((name, diridx));
        }
        Ok((
            4,
            directories,
            files,
            Vec::new(),
            min_inst,
            line_base,
            line_range,
            opcode_base,
        ))
    }
}

/// Read one line-header table value. String forms return `Some(text)`;
/// numeric forms are consumed and reported as their decimal text so the
/// dir-index content type can recover them.
fn table_str(table: &[u8], off: u64) -> String {
    match table.get(off as usize..) {
        Some(s) => {
            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        }
        None => String::new(),
    }
}

fn line_header_value(
    r: &mut Reader,
    form: u64,
    dwarf64: bool,
    strtab: &[u8],
    line_str: &[u8],
) -> Option<String> {
    match form {
        0x08 => r.cstr().ok(),
        0x0f => r.uleb().ok().map(|v| v.to_string()),
        0x0b => Some((r.u8().ok()?).to_string()),
        0x05 => Some((r.u16().ok()?).to_string()),
        0x06 => Some((r.u32().ok()?).to_string()),
        0x07 => Some((r.u64().ok()?).to_string()),
        0x1e => {
            r.bytes(16).ok()?;
            Some(String::new())
        }
        0x0e => {
            let off = if dwarf64 {
                r.u64().ok()?
            } else {
                r.u32().ok()? as u64
            };
            Some(table_str(strtab, off))
        }
        0x1f => {
            let off = if dwarf64 {
                r.u64().ok()?
            } else {
                r.u32().ok()? as u64
            };
            Some(table_str(line_str, off))
        }
        0x0d => r.sleb().ok().map(|v| v.to_string()),
        0x17 => {
            // sec_offset: consumed as decimal text (only a content
            // type that reads it as a number can use it).
            let off = if dwarf64 {
                r.u64().ok()?
            } else {
                r.u32().ok()? as u64
            };
            Some(off.to_string())
        }
        0x19 => Some("1".to_string()), // flag_present: no bytes
        // Block/exprloc/ref forms: consumed and discarded, so an
        // unrecognised content type still keeps the table aligned.
        0x09 | 0x18 => {
            let n = r.uleb().ok()? as usize;
            r.bytes(n).ok()?;
            None
        }
        0x0a => {
            let n = r.u8().ok()? as usize;
            r.bytes(n).ok()?;
            None
        }
        0x03 => {
            let n = r.u16().ok()? as usize;
            r.bytes(n).ok()?;
            None
        }
        0x04 => {
            let n = r.u32().ok()? as usize;
            r.bytes(n).ok()?;
            None
        }
        0x11 => {
            r.u8().ok()?;
            None
        }
        0x12 => {
            r.u16().ok()?;
            None
        }
        0x13 => {
            r.u32().ok()?;
            None
        }
        0x14 => {
            r.u64().ok()?;
            None
        }
        0x15 => {
            r.uleb().ok()?;
            None
        }
        // strx family: the CU's .debug_str_offsets base is not handed
        // to the line parser, so these are consumed but unresolved.
        0x1a => {
            r.uleb().ok()?;
            None
        }
        0x25 => {
            r.u8().ok()?;
            None
        }
        0x26 => {
            r.u16().ok()?;
            None
        }
        0x27 => {
            r.bytes(3).ok()?;
            None
        }
        0x28 => {
            r.u32().ok()?;
            None
        }
        _ => None,
    }
}

// === Accelerator tables: .debug_names (DWARF5) and .gdb_index ===
//
// The CU DIE walk in `parse` stays authoritative. These parsers are
// cross-checks: `.debug_names` names DIEs (name + DIE offset, no
// address), `.gdb_index` names only CUs. Merging therefore goes
// through the existing DIE processing (see the merge helpers below
// and their call site in `parse`), never around it.

/// One `.debug_names` entry: the indexed name, the absolute DIE
/// offset in `.debug_info` (CU base + `DW_IDX_die_offset`), and the
/// DIE's tag from its entry abbreviation.
#[derive(Clone, Debug)]
pub struct DebugNameEntry {
    pub name: String,
    pub die_offset: u64,
    pub tag: u64,
}

const NAMES_MAX_BUCKETS: usize = 1_000_000;
const NAMES_MAX_NAMES: usize = 1_000_000;
const NAMES_MAX_UNITS: usize = 1_000_000;
const NAMES_MAX_ENTRIES: usize = 1_000_000;
const NAMES_MAX_ABBREVS: usize = 100_000;
const NAMES_MAX_DIES_PER_NAME: usize = 10_000;
const DW_IDX_COMPILE_UNIT: u64 = 1;
const DW_IDX_TYPE_UNIT: u64 = 2;
const DW_IDX_DIE_OFFSET: u64 = 3;
const DW_TAG_SUBPROGRAM_NAMES: u64 = 0x2e;

/// `.debug_names` abbreviation: code -> (tag, [(DW_IDX index, form,
/// implicit const)]). Unlike a `.debug_abbrev` row there is no
/// DW_CHILDREN byte (DWARF5 6.1.1.4.7); pairs end with (0, 0) and
/// the table with code 0.
struct NamesAbbrev {
    tag: u64,
    attrs: Vec<(u64, u64, Option<i64>)>,
}

struct NamesUnit {
    dwarf64: bool,
    cu_list: Vec<u64>,
    local_tu_list: Vec<u64>,
    buckets: Vec<u32>,
    hashes: Vec<u32>,
    string_offsets: Vec<u64>,
    entry_offsets: Vec<u64>,
    abbrevs: HashMap<u64, NamesAbbrev>,
    pool_start: usize,
    unit_end: usize,
}

#[derive(Default)]
struct NamesRawDie {
    tag: u64,
    die_offset: Option<u64>,
    cu_index: Option<u64>,
    tu_index: Option<u64>,
}

fn names_read_offset(r: &mut Reader, dwarf64: bool) -> Result<u64, String> {
    if dwarf64 {
        r.u64()
    } else {
        Ok(r.u32()? as u64)
    }
}

fn names_check_fits(unit_end: usize, pos: usize, size: usize, what: &str) -> Result<(), String> {
    if pos > unit_end || unit_end - pos < size {
        return Err(format!("debug_names: {what} overruns its unit"));
    }
    Ok(())
}

/// Parse one Name Index unit starting at `pos` (DWARF5 7.3.2):
/// initial length, version (must be 5), padding, CU / local TU /
/// foreign TU counts, bucket and name counts, abbreviation table
/// *size* (the spec field is a size in bytes, not an offset; the
/// table itself immediately follows the name table), augmentation
/// size + string (padded to 4-byte alignment), CU list, local TU
/// list, foreign TU signatures (8 bytes each), bucket array, hash
/// array, name table (string offsets, then entry offsets), the
/// abbreviation table, and finally the entry pool the entry
/// offsets index into. Returns the unit and the next unit's offset.
fn parse_names_unit(bytes: &[u8], pos: usize) -> Result<(NamesUnit, usize), String> {
    let mut r = Reader::at(bytes, pos);
    let first = r.u32()?;
    let (unit_len, dwarf64) = if first == 0xffff_ffff {
        (r.u64()?, true)
    } else {
        (first as u64, false)
    };
    let unit_len =
        usize::try_from(unit_len).map_err(|_| "debug_names: unit length overflow".to_string())?;
    let unit_end = r
        .pos
        .checked_add(unit_len)
        .filter(|&e| e <= bytes.len() && e > pos)
        .ok_or("debug_names: truncated unit")?;
    let version = r.u16()?;
    if version != 5 {
        return Err(format!("debug_names: unsupported version {version}"));
    }
    r.u16()?; // padding
    let cu_count = r.u32()? as usize;
    let local_tu_count = r.u32()? as usize;
    let foreign_tu_count = r.u32()? as usize;
    let bucket_count = r.u32()? as usize;
    let name_count = r.u32()? as usize;
    let abbrev_size = r.u32()? as usize;
    let aug_size = r.u32()? as usize;
    if cu_count > NAMES_MAX_UNITS
        || local_tu_count > NAMES_MAX_UNITS
        || foreign_tu_count > NAMES_MAX_UNITS
        || bucket_count > NAMES_MAX_BUCKETS
        || name_count > NAMES_MAX_NAMES
        || abbrev_size > unit_end
    {
        return Err("debug_names: header count too large".to_string());
    }
    let offset_size = if dwarf64 { 8 } else { 4 };
    names_check_fits(unit_end, r.pos, aug_size, "augmentation")?;
    r.bytes(aug_size)?;
    let aug_pad = (4 - (aug_size & 3)) & 3;
    names_check_fits(unit_end, r.pos, aug_pad, "augmentation padding")?;
    r.bytes(aug_pad)?;
    let read_offsets = |r: &mut Reader, count: usize, what: &str| -> Result<Vec<u64>, String> {
        let size = count
            .checked_mul(offset_size)
            .ok_or("debug_names: table size overflow")?;
        names_check_fits(unit_end, r.pos, size, what)?;
        let mut v = Vec::with_capacity(count);
        for _ in 0..count {
            v.push(names_read_offset(r, dwarf64)?);
        }
        Ok(v)
    };
    let cu_list = read_offsets(&mut r, cu_count, "CU list")?;
    let local_tu_list = read_offsets(&mut r, local_tu_count, "local TU list")?;
    let foreign_size = foreign_tu_count
        .checked_mul(8)
        .ok_or("debug_names: table size overflow")?;
    names_check_fits(unit_end, r.pos, foreign_size, "foreign TU list")?;
    r.bytes(foreign_size)?;
    let mut buckets = Vec::new();
    let mut hashes = Vec::new();
    if bucket_count > 0 {
        names_check_fits(unit_end, r.pos, bucket_count * 4, "buckets")?;
        for _ in 0..bucket_count {
            buckets.push(r.u32()?);
        }
        names_check_fits(unit_end, r.pos, name_count * 4, "hashes")?;
        for _ in 0..name_count {
            hashes.push(r.u32()?);
        }
    }
    let string_offsets = read_offsets(&mut r, name_count, "string offsets")?;
    let entry_offsets = read_offsets(&mut r, name_count, "entry offsets")?;
    let abbrev_start = r.pos;
    let abbrev_end = abbrev_start
        .checked_add(abbrev_size)
        .filter(|&e| e <= unit_end)
        .ok_or("debug_names: abbreviation table overruns its unit")?;
    let mut abbrevs = HashMap::new();
    {
        let abbrev_bytes = &bytes[abbrev_start..abbrev_end];
        let mut p = 0usize;
        while p < abbrev_bytes.len() {
            if abbrevs.len() >= NAMES_MAX_ABBREVS {
                return Err("debug_names: too many abbreviations".to_string());
            }
            let mut ar = Reader::at(abbrev_bytes, p);
            let code = ar.uleb()?;
            if code == 0 {
                break;
            }
            let tag = ar.uleb()?;
            p = ar.pos;
            let mut attrs = Vec::new();
            loop {
                let mut ar2 = Reader::at(abbrev_bytes, p);
                let idx = ar2.uleb()?;
                let form = ar2.uleb()?;
                p = ar2.pos;
                if idx == 0 && form == 0 {
                    break;
                }
                let implicit = if form == 0x21 {
                    let mut ar3 = Reader::at(abbrev_bytes, p);
                    let v = ar3.sleb()?;
                    p = ar3.pos;
                    Some(v)
                } else {
                    None
                };
                attrs.push((idx, form, implicit));
            }
            abbrevs.insert(code, NamesAbbrev { tag, attrs });
        }
    }
    Ok((
        NamesUnit {
            dwarf64,
            cu_list,
            local_tu_list,
            buckets,
            hashes,
            string_offsets,
            entry_offsets,
            abbrevs,
            pool_start: abbrev_end,
            unit_end,
        },
        unit_end,
    ))
}

/// Read (for `DW_IDX_die_offset` & friends) or skip one entry-pool
/// form value. `DW_FORM_addr` assumes 8 bytes: the index forms
/// producers emit for die offsets are the ref/Data forms below.
fn read_names_form(
    r: &mut Reader,
    form: u64,
    dwarf64: bool,
    implicit: Option<i64>,
    depth: usize,
) -> Result<Option<u64>, String> {
    if depth > 16 {
        return Err("debug_names: DW_FORM_indirect nested too deep".to_string());
    }
    Ok(match form {
        0x01 => Some(r.u64()?), // addr (8 bytes, see above)
        0x03 => {
            let n = r.u16()? as usize; // block2
            r.bytes(n)?;
            None
        }
        0x04 => {
            let n = r.u32()? as usize; // block4
            r.bytes(n)?;
            None
        }
        0x05 => Some(r.u16()? as u64), // data2
        0x06 => Some(r.u32()? as u64), // data4
        0x07 => Some(r.u64()?),        // data8
        0x08 => {
            r.cstr()?; // string
            None
        }
        0x09 => {
            let n = r.uleb()? as usize; // block
            r.bytes(n)?;
            None
        }
        0x0a => {
            let n = r.u8()? as usize; // block1
            r.bytes(n)?;
            None
        }
        0x0b | 0x0c => Some(r.u8()? as u64), // data1 / flag
        0x0d => Some(r.sleb()? as u64),      // sdata
        0x0e | 0x10 | 0x17 | 0x1d | 0x1f => Some(names_read_offset(r, dwarf64)?),
        0x0f | 0x15 | 0x1a | 0x1b | 0x22 | 0x23 => Some(r.uleb()?), // udata/ref_udata/strx/addrx/loclistx/rnglistx
        0x11 => Some(r.u8()? as u64),                               // ref1
        0x12 => Some(r.u16()? as u64),                              // ref2
        0x13 => Some(r.u32()? as u64),                              // ref4
        0x14 => Some(r.u64()?),                                     // ref8
        0x16 => {
            let inner = r.uleb()?;
            return read_names_form(r, inner, dwarf64, None, depth + 1);
        }
        0x18 => {
            let n = r.uleb()? as usize; // exprloc
            r.bytes(n)?;
            None
        }
        0x19 => Some(1), // flag_present
        0x1c => {
            r.bytes(4)?; // ref_sup4
            None
        }
        0x1e => {
            r.bytes(16)?; // data16
            None
        }
        0x20 => Some(r.u64()?),                      // ref_sig8
        0x21 => Some(implicit.unwrap_or(0) as u64),  // implicit_const
        0x24 => Some(r.u64()?),                      // ref_sup8
        0x25 | 0x29 | 0xa5 => Some(r.u8()? as u64),  // strx1 / addrx1 / rnglistx1
        0x26 | 0x2a | 0xa6 => Some(r.u16()? as u64), // strx2 / addrx2 / rnglistx2
        0x27 | 0x2b | 0xa7 => {
            let b = r.bytes(3)?;
            Some(b[0] as u64 | (b[1] as u64) << 8 | (b[2] as u64) << 16)
        }
        0x28 | 0x2c | 0xa8 => Some(r.u32()? as u64), // strx4 / addrx4 / rnglistx4
        _ => return Err(format!("debug_names: unsupported form 0x{form:x}")),
    })
}

fn names_entry_dies(
    bytes: &[u8],
    unit: &NamesUnit,
    name_idx: usize,
) -> Result<Vec<NamesRawDie>, String> {
    let rel = *unit
        .entry_offsets
        .get(name_idx)
        .ok_or("debug_names: entry index out of range")?;
    let pos = unit
        .pool_start
        .checked_add(rel as usize)
        .filter(|&p| p < unit.unit_end)
        .ok_or("debug_names: entry offset out of range")?;
    let mut r = Reader::at(bytes, pos);
    let mut out = Vec::new();
    loop {
        if out.len() >= NAMES_MAX_DIES_PER_NAME {
            return Err("debug_names: too many DIEs for one name".to_string());
        }
        let code = r.uleb()?;
        if code == 0 {
            return Ok(out);
        }
        if r.pos > unit.unit_end {
            return Err("debug_names: entry overruns its unit".to_string());
        }
        let abbrev = unit
            .abbrevs
            .get(&code)
            .ok_or_else(|| format!("debug_names: unknown abbrev code {code}"))?;
        let mut raw = NamesRawDie {
            tag: abbrev.tag,
            ..NamesRawDie::default()
        };
        for (idx, form, implicit) in &abbrev.attrs {
            let v = read_names_form(&mut r, *form, unit.dwarf64, *implicit, 0)?;
            match *idx {
                DW_IDX_DIE_OFFSET => raw.die_offset = v,
                DW_IDX_COMPILE_UNIT => raw.cu_index = v,
                DW_IDX_TYPE_UNIT => raw.tu_index = v,
                _ => {}
            }
        }
        if r.pos > unit.unit_end {
            return Err("debug_names: entry overruns its unit".to_string());
        }
        out.push(raw);
    }
}

/// `DW_IDX_die_offset` is CU-relative. Base: the `DW_IDX_compile_unit`
/// (or `DW_IDX_type_unit`, into the local TU list) entry when the
/// abbreviation carries one, else the sole CU/TU when there is
/// exactly one, else 0 (already absolute, e.g. a split unit).
fn names_resolve_die(unit: &NamesUnit, raw: &NamesRawDie, die_offset: u64) -> u64 {
    let base = if let Some(ci) = raw.cu_index {
        unit.cu_list.get(ci as usize).copied()
    } else if let Some(ti) = raw.tu_index {
        unit.local_tu_list.get(ti as usize).copied()
    } else if unit.cu_list.len() + unit.local_tu_list.len() == 1 {
        unit.cu_list
            .first()
            .copied()
            .or_else(|| unit.local_tu_list.first().copied())
    } else {
        None
    };
    base.unwrap_or(0).saturating_add(die_offset)
}

fn parse_debug_names_entries(names: &[u8], strtab: &[u8]) -> Result<Vec<DebugNameEntry>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < names.len() {
        let (unit, next) = parse_names_unit(names, pos)?;
        for i in 0..unit.string_offsets.len() {
            let name = table_str(strtab, unit.string_offsets[i]);
            for raw in names_entry_dies(names, &unit, i)? {
                if let Some(die) = raw.die_offset {
                    out.push(DebugNameEntry {
                        name: name.clone(),
                        die_offset: names_resolve_die(&unit, &raw, die),
                        tag: raw.tag,
                    });
                    if out.len() > NAMES_MAX_ENTRIES {
                        return Err("debug_names: too many entries".to_string());
                    }
                }
            }
        }
        pos = next;
    }
    Ok(out)
}

/// Parse a whole `.debug_names` section (one or more Name Index
/// units) against `.debug_str`, returning `(name, DIE offset)`
/// pairs with DIE offsets absolute in `.debug_info`. Enumeration
/// follows the name table; the bucket/hash arrays are validated
/// structurally here and used by [`lookup_debug_names`].
pub fn parse_debug_names(names: &[u8], strtab: &[u8]) -> Result<Vec<(String, u64)>, String> {
    Ok(parse_debug_names_entries(names, strtab)?
        .into_iter()
        .map(|e| (e.name, e.die_offset))
        .collect())
}

fn names_fold(name: &str) -> String {
    name.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// DWARF5 name hash (6.1.1.4.5): DJB over the case-folded name.
fn debug_names_hash(name: &str) -> u32 {
    let mut h: u32 = 5381;
    for c in name.chars() {
        let f = c.to_lowercase().next().unwrap_or(c);
        h = h.wrapping_mul(33).wrapping_add(f as u32);
    }
    h
}

/// Hash lookup in `.debug_names`: bucket = hash % bucket_count,
/// bucket value = 1-based first name of the bucket (0 = empty,
/// names are grouped by bucket in ascending order), then compare
/// hashes and case-folded strings. Falls back to a name-table
/// scan when the hash path finds nothing (case-folding mismatch),
/// and scans directly when the unit has no hash table.
pub fn lookup_debug_names(
    names: &[u8],
    strtab: &[u8],
    query: &str,
) -> Result<Vec<(String, u64)>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let qhash = debug_names_hash(query);
    let qfold = names_fold(query);
    while pos < names.len() {
        let (unit, next) = parse_names_unit(names, pos)?;
        let collect = |idx: usize, out: &mut Vec<(String, u64)>| -> Result<(), String> {
            let name = table_str(strtab, unit.string_offsets[idx]);
            for raw in names_entry_dies(names, &unit, idx)? {
                if let Some(die) = raw.die_offset {
                    out.push((name.clone(), names_resolve_die(&unit, &raw, die)));
                }
            }
            Ok(())
        };
        let mut found = Vec::new();
        if !unit.buckets.is_empty() {
            let b = (qhash % unit.buckets.len() as u32) as usize;
            let start = unit.buckets[b] as usize;
            if start > unit.string_offsets.len() {
                return Err("debug_names: bucket index out of range".to_string());
            }
            if start > 0 {
                let mut end_excl = unit.string_offsets.len() + 1;
                for j in b + 1..unit.buckets.len() {
                    if unit.buckets[j] != 0 {
                        end_excl = unit.buckets[j] as usize;
                        break;
                    }
                }
                for name_no in start..end_excl {
                    let idx = name_no - 1;
                    if unit.hashes.get(idx) == Some(&qhash)
                        && names_fold(&table_str(strtab, unit.string_offsets[idx])) == qfold
                    {
                        collect(idx, &mut found)?;
                    }
                }
            }
        }
        if found.is_empty() {
            for idx in 0..unit.string_offsets.len() {
                if names_fold(&table_str(strtab, unit.string_offsets[idx])) == qfold {
                    collect(idx, &mut found)?;
                }
            }
        }
        out.extend(found);
        pos = next;
    }
    Ok(out)
}

/// Merge `.debug_names` entries the CU walk missed (subprogram
/// DIEs only) by re-parsing each such DIE alone in its CU context
/// through the existing DIE processing. Entries already seen, or
/// with no containing CU in `.debug_info`, are skipped; a DIE that
/// fails to parse is rolled back. Validation only over a
/// successful walk: this changes nothing when the walk saw the
/// same DIEs, as it should.
fn merge_debug_names_entries(parser: &mut Parser, entries: &[DebugNameEntry]) {
    let mut merged = false;
    for e in entries {
        if e.tag != DW_TAG_SUBPROGRAM_NAMES || parser.die_names.contains_key(&e.die_offset) {
            continue;
        }
        let Some(ctx) = parser
            .cus
            .iter()
            .find(|c| e.die_offset >= c.offset && (e.die_offset as usize) < c.end)
            .cloned()
        else {
            continue;
        };
        let Some(table) = parser.abbrevs.get(&ctx.abbrev_off).cloned() else {
            continue;
        };
        let (fl, il) = (parser.functions.len(), parser.inlined.len());
        let (mut str_base, mut addr_base) = (ctx.str_base, ctx.addr_base);
        let (mut rnglists_base, mut ranges_base, mut loclists_base, mut cu_base_addr) = (
            ctx.rnglists_base,
            ctx.ranges_base,
            ctx.loclists_base,
            ctx.cu_base_addr,
        );
        let res = parser.parse_children(
            e.die_offset as usize,
            &table,
            ctx.addr_size,
            ctx.dwarf64,
            ctx.version,
            None,
            None,
            0,
            &mut str_base,
            &mut addr_base,
            &mut rnglists_base,
            &mut ranges_base,
            &mut loclists_base,
            &mut cu_base_addr,
            ctx.offset,
            ctx.end,
            Some(0),
        );
        match res {
            Ok(_) => merged = true,
            Err(_) => {
                parser.functions.truncate(fl);
                parser.inlined.truncate(il);
            }
        }
    }
    if merged {
        dedup_functions(parser);
    }
}

fn dedup_functions(parser: &mut Parser) {
    let mut seen = HashSet::new();
    parser
        .functions
        .retain(|f| seen.insert((f.name.clone(), f.addr)));
}

// === .debug_pubnames / .debug_pubtypes (DWARF4 6.1.3) ===
//
// Identical layout in both sections, one unit per CU: unit_length
// (initial length), version (2), debug_info_offset (offset of the
// CU header in .debug_info — not an abbrev offset), debug_info_length,
// then (die_offset, name) entries terminated by die_offset 0, where
// die_offset is relative to that CU header. The CU walk in `parse`
// stays authoritative; merging mirrors `.debug_names`.

const PUBNAMES_MAX_ENTRIES: usize = 1_000_000;

/// Parse a `.debug_pubnames` or `.debug_pubtypes` section (both use
/// the DWARF4 6.1.3 layout above), returning `(name, DIE offset)`
/// pairs with DIE offsets absolute in `.debug_info`
/// (`debug_info_offset + die_offset`, like [`parse_debug_names`]).
/// `dwarf64` selects 64-bit header/entry fields; an initial-length
/// `0xffffffff` escape is always honoured and forces DWARF64 for its
/// unit. A unit whose version is not 2 is skipped; a truncated unit
/// ends parsing, keeping the entries collected so far. Never panics
/// on hostile bytes.
pub fn parse_pubnames(section: &[u8], dwarf64: bool) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < section.len() {
        let mut r = Reader::at(section, pos);
        let Ok(first) = r.u32() else { break };
        let (unit_len, unit64) = if first == 0xffff_ffff {
            match r.u64() {
                Ok(v) => (v, true),
                Err(_) => break,
            }
        } else {
            (first as u64, dwarf64)
        };
        let Some(unit_end) = (r.pos as u64)
            .checked_add(unit_len)
            .and_then(|e| usize::try_from(e).ok())
            .filter(|&e| e > r.pos && e <= section.len())
        else {
            break;
        };
        let Ok(version) = r.u16() else { break };
        if version != 2 {
            pos = unit_end;
            continue;
        }
        let offset_size = if unit64 { 8 } else { 4 };
        let Ok(info_offset) = names_read_offset(&mut r, unit64) else {
            break;
        };
        let Ok(_info_length) = names_read_offset(&mut r, unit64) else {
            break;
        };
        loop {
            if r.pos >= unit_end || unit_end - r.pos < offset_size {
                break;
            }
            let Ok(rel) = names_read_offset(&mut r, unit64) else {
                break;
            };
            if rel == 0 {
                break;
            }
            let Some(nul) = section[r.pos..unit_end].iter().position(|&b| b == 0) else {
                break;
            };
            let name = String::from_utf8_lossy(&section[r.pos..r.pos + nul]).into_owned();
            r.pos += nul + 1;
            if !name.is_empty() {
                out.push((name, info_offset.saturating_add(rel)));
                if out.len() >= PUBNAMES_MAX_ENTRIES {
                    return out;
                }
            }
        }
        if unit_end <= pos {
            break;
        }
        pos = unit_end;
    }
    out
}

/// Merge `.debug_pubnames`/`.debug_pubtypes` entries the CU walk
/// missed, mirroring [`merge_debug_names_entries`]: the walk is
/// authoritative, so an entry whose DIE offset is already in
/// `die_names` changes nothing; a missed DIE is re-parsed alone in
/// its CU context through the existing DIE processing (a subprogram
/// DIE yields a function, a type/variable DIE from `.debug_pubtypes`
/// only records its name), rolling back on failure and deduping
/// afterwards. Entries with no containing CU are skipped: the
/// accelerator alone carries no address/size. The entry name is not
/// used directly — the re-parsed DIE supplies name and bounds.
fn merge_pubnames_entries(parser: &mut Parser, entries: &[(String, u64)]) {
    let mut merged = false;
    for (_name, die_offset) in entries {
        let die_offset = *die_offset;
        if parser.die_names.contains_key(&die_offset) {
            continue;
        }
        let Some(ctx) = parser
            .cus
            .iter()
            .find(|c| die_offset >= c.offset && (die_offset as usize) < c.end)
            .cloned()
        else {
            continue;
        };
        let Some(table) = parser.abbrevs.get(&ctx.abbrev_off).cloned() else {
            continue;
        };
        let (fl, il) = (parser.functions.len(), parser.inlined.len());
        let (mut str_base, mut addr_base) = (ctx.str_base, ctx.addr_base);
        let (mut rnglists_base, mut ranges_base, mut loclists_base, mut cu_base_addr) = (
            ctx.rnglists_base,
            ctx.ranges_base,
            ctx.loclists_base,
            ctx.cu_base_addr,
        );
        let res = parser.parse_children(
            die_offset as usize,
            &table,
            ctx.addr_size,
            ctx.dwarf64,
            ctx.version,
            None,
            None,
            0,
            &mut str_base,
            &mut addr_base,
            &mut rnglists_base,
            &mut ranges_base,
            &mut loclists_base,
            &mut cu_base_addr,
            ctx.offset,
            ctx.end,
            Some(0),
        );
        match res {
            Ok(_) => merged = true,
            Err(_) => {
                parser.functions.truncate(fl);
                parser.inlined.truncate(il);
            }
        }
    }
    if merged {
        dedup_functions(parser);
    }
}

// === .debug_aranges (DWARF4 6.1.2) ===
//
// One set per CU: an initial length, version (2), the CU's
// .debug_info offset, address_size and segment_selector_size,
// padding so the first tuple starts at a multiple of the tuple
// size (segment_selector_size + 2 * address_size) from the set
// start, then (segment, address, length) tuples terminated by an
// all-zero tuple. The CU walk in `parse` stays authoritative: a
// set carries CU address ranges only (no DIEs or names), so this
// parser is a cross-check/index source and is deliberately not
// used to discover functions.

const ARANGES_MAX_SETS: usize = 1_000_000;
const ARANGES_MAX_RANGES: usize = 1_000_000;

/// One `.debug_aranges` set: the `cu_offset` of its CU header in
/// `.debug_info` and its `(address, length)` tuples in list order
/// (the terminating all-zero tuple excluded; segment selectors are
/// consumed and ignored).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArangeSet {
    pub cu_offset: u64,
    pub ranges: Vec<(u64, u64)>,
}

/// Parse a whole `.debug_aranges` section into its sets in section
/// order. Empty input yields no sets. A truncated header or set,
/// an unsupported version or address size, or a missing terminator
/// is an error (never a panic on hostile bytes), in the style of
/// [`parse_debug_names`].
pub fn parse_aranges(data: &[u8]) -> Result<Vec<ArangeSet>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let set_start = pos;
        let mut r = Reader::at(data, pos);
        let trunc_header = || "debug_aranges: truncated header".to_string();
        let first = r.u32().map_err(|_| trunc_header())?;
        let dwarf64 = first == 0xffff_ffff;
        let unit_len = if dwarf64 {
            r.u64().map_err(|_| trunc_header())?
        } else {
            first as u64
        };
        let header_size = if dwarf64 {
            12 + 2 + 8 + 1 + 1
        } else {
            4 + 2 + 4 + 1 + 1
        };
        let Some(unit_end) = (r.pos as u64)
            .checked_add(unit_len)
            .and_then(|e| usize::try_from(e).ok())
        else {
            return Err("debug_aranges: length exceeds section size".to_string());
        };
        if unit_end > data.len() {
            return Err("debug_aranges: length exceeds section size".to_string());
        }
        if unit_end < set_start.checked_add(header_size).unwrap_or(usize::MAX) {
            return Err(trunc_header());
        }
        let version = r.u16().map_err(|_| trunc_header())?;
        if version != 2 {
            return Err(format!("debug_aranges: unsupported version {version}"));
        }
        let cu_offset = if dwarf64 {
            r.u64().map_err(|_| trunc_header())?
        } else {
            r.u32().map(|v| v as u64).map_err(|_| trunc_header())?
        };
        let addr_size = r.u8().map_err(|_| trunc_header())?;
        let segment_size = r.u8().map_err(|_| trunc_header())?;
        if !matches!(addr_size, 2 | 4 | 8) {
            return Err(format!("debug_aranges: bad address size {addr_size}"));
        }
        let tuple_size = segment_size as usize + 2 * addr_size as usize;
        let header_len = r.pos - set_start;
        let padding = (tuple_size - header_len % tuple_size) % tuple_size;
        r.pos += padding;
        if r.pos > unit_end {
            return Err(trunc_header());
        }
        let mut ranges = Vec::new();
        loop {
            if r.pos + tuple_size > unit_end {
                return Err("debug_aranges: truncated set".to_string());
            }
            let segment = r
                .bytes(segment_size as usize)
                .map_err(|_| "debug_aranges: truncated set".to_string())?;
            let addr = r
                .addr(addr_size)
                .map_err(|_| "debug_aranges: truncated set".to_string())?;
            let len = r
                .addr(addr_size)
                .map_err(|_| "debug_aranges: truncated set".to_string())?;
            if addr == 0 && len == 0 && segment.iter().all(|&b| b == 0) {
                break;
            }
            ranges.push((addr, len));
            if ranges.len() > ARANGES_MAX_RANGES {
                return Err("debug_aranges: too many ranges".to_string());
            }
        }
        out.push(ArangeSet { cu_offset, ranges });
        if out.len() > ARANGES_MAX_SETS {
            return Err("debug_aranges: too many sets".to_string());
        }
        pos = unit_end;
    }
    Ok(out)
}

// .gdb_index (GDB accelerator, versions 7-9; 1-6 rejected):
// header (version, CU list / TU list / address area / symbol
// table / [shortcut table, v9] / constant pool offsets), then
// CU pairs (offset, length), TU triplets, address entries
// (low, high, CU index), an open-addressed symbol hash table of
// (name offset, CU vector offset) pairs into the constant pool,
// and the constant pool itself (CU vectors, then strings). A
// symbol names CUs only — there is no DIE offset to merge.

/// One `.gdb_index` symbol: name plus the `.debug_info` offsets
/// of every CU defining it.
#[derive(Clone, Debug, Default)]
pub struct GdbIndexSymbol {
    pub name: String,
    pub cu_offsets: Vec<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct GdbIndex {
    pub version: u32,
    pub cu_list: Vec<(u64, u64)>,
    pub address_area: Vec<(u64, u64, u32)>,
    /// Raw (name offset, CU vector offset) symbol-table slots.
    pub symbol_slots: Vec<(u32, u32)>,
    pub symbols: Vec<GdbIndexSymbol>,
    pub const_pool_offset: usize,
}

const GDB_MAX_CUS: usize = 1_000_000;
const GDB_MAX_SLOTS: usize = 4_000_000;
const GDB_MAX_CUVEC: usize = 100_000;

fn gdb_decode_cuvec(
    cu_list: &[(u64, u64)],
    const_pool: &[u8],
    vec_off: u32,
) -> Result<Vec<u64>, String> {
    let mut r = Reader::at(const_pool, vec_off as usize);
    let n = r.u32()? as usize;
    if n > GDB_MAX_CUVEC {
        return Err("gdb_index: CU vector too large".to_string());
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let e = r.u32()?;
        // v7 packs kind/static bits above bit 24; the CU index is
        // the low 24 bits (v<7 values are the plain index).
        let idx = (e & 0x00ff_ffff) as usize;
        let cu = cu_list.get(idx).ok_or("gdb_index: CU index out of range")?;
        out.push(cu.0);
    }
    Ok(out)
}

/// Parse a `.gdb_index` section. Versions 7-9 only (the headered
/// layout documented in the GDB manual, Appendix J); older
/// versions use a different symbol-table layout and are rejected.
pub fn parse_gdb_index(bytes: &[u8]) -> Result<GdbIndex, String> {
    if bytes.len() < 24 {
        return Err("gdb_index: truncated header".to_string());
    }
    let mut hr = Reader::new(bytes);
    let version = hr.u32()?;
    let (cu_off, tu_off, addr_off, sym_off, sym_end, const_off) = match version {
        7 | 8 => {
            let cu = hr.u32()?;
            let tu = hr.u32()?;
            let a = hr.u32()?;
            let s = hr.u32()?;
            let c = hr.u32()?;
            (cu, tu, a, s, c, c)
        }
        9 => {
            let cu = hr.u32()?;
            let tu = hr.u32()?;
            let a = hr.u32()?;
            let s = hr.u32()?;
            let shortcut = hr.u32()?;
            let c = hr.u32()?;
            (cu, tu, a, s, shortcut, c)
        }
        _ => return Err(format!("gdb_index: unsupported version {version}")),
    };
    let (cu_off, tu_off, addr_off, sym_off, sym_end, const_off) = (
        cu_off as usize,
        tu_off as usize,
        addr_off as usize,
        sym_off as usize,
        sym_end as usize,
        const_off as usize,
    );
    let header_size = hr.pos;
    if cu_off < header_size
        || !(cu_off <= tu_off && tu_off <= addr_off && addr_off <= sym_off)
        || !(sym_off <= sym_end && sym_end <= const_off && const_off <= bytes.len())
    {
        return Err("gdb_index: bad area offsets".to_string());
    }
    if (tu_off - cu_off) % 16 != 0
        || (addr_off - tu_off) % 24 != 0
        || (sym_off - addr_off) % 20 != 0
    {
        return Err("gdb_index: misaligned area size".to_string());
    }
    let cu_count = (tu_off - cu_off) / 16;
    if cu_count > GDB_MAX_CUS || (sym_off - addr_off) / 20 > GDB_MAX_CUS {
        return Err("gdb_index: table too large".to_string());
    }
    let mut r = Reader::at(bytes, cu_off);
    let mut cu_list = Vec::with_capacity(cu_count);
    for _ in 0..cu_count {
        cu_list.push((r.u64()?, r.u64()?));
    }
    let mut r = Reader::at(bytes, addr_off);
    let mut address_area = Vec::new();
    while r.pos < sym_off {
        address_area.push((r.u64()?, r.u64()?, r.u32()?));
    }
    if (sym_end - sym_off) % 8 != 0 {
        return Err("gdb_index: misaligned symbol table".to_string());
    }
    let slot_count = (sym_end - sym_off) / 8;
    if slot_count > GDB_MAX_SLOTS {
        return Err("gdb_index: symbol table too large".to_string());
    }
    let const_pool = &bytes[const_off..];
    let mut symbol_slots = Vec::with_capacity(slot_count);
    let mut symbols = Vec::new();
    for i in 0..slot_count {
        let mut sr = Reader::at(bytes, sym_off + i * 8);
        let slot = (sr.u32()?, sr.u32()?);
        symbol_slots.push(slot);
        if slot == (0, 0) {
            continue;
        }
        let name = table_str(const_pool, slot.0 as u64);
        let cu_offsets = gdb_decode_cuvec(&cu_list, const_pool, slot.1)?;
        symbols.push(GdbIndexSymbol { name, cu_offsets });
    }
    Ok(GdbIndex {
        version,
        cu_list,
        address_area,
        symbol_slots,
        symbols,
        const_pool_offset: const_off,
    })
}

/// GDB symbol hash, versions 5-7 (9 keeps it): `r = r*67 +
/// tolower(c) - 113` per character, wrapping.
fn gdb_index_hash(name: &str) -> u32 {
    let mut h: u32 = 0;
    for b in name.bytes() {
        h = h
            .wrapping_mul(67)
            .wrapping_add(b.to_ascii_lowercase() as u32)
            .wrapping_sub(113);
    }
    h
}

/// Open-addressing probe by [`gdb_index_hash`]: slot =
/// hash & (size-1), step = ((hash*17) & (size-1)) | 1. Returns
/// the defining CU offsets for `query`, or an empty vec.
pub fn lookup_gdb_index(bytes: &[u8], query: &str) -> Result<Vec<u64>, String> {
    let index = parse_gdb_index(bytes)?;
    let size = index.symbol_slots.len();
    if size == 0 || size & (size - 1) != 0 {
        return Ok(match index.symbols.iter().find(|s| s.name == query) {
            Some(s) => s.cu_offsets.clone(),
            None => Vec::new(),
        });
    }
    let const_pool = &bytes[index.const_pool_offset..];
    let hash = gdb_index_hash(query);
    let mut pos = (hash as usize) & (size - 1);
    let step = (((hash.wrapping_mul(17)) as usize) & (size - 1)) | 1;
    for _ in 0..size {
        let slot = index.symbol_slots[pos];
        if slot == (0, 0) {
            return Ok(Vec::new());
        }
        if table_str(const_pool, slot.0 as u64) == query {
            return gdb_decode_cuvec(&index.cu_list, const_pool, slot.1);
        }
        pos = (pos + step) & (size - 1);
    }
    Ok(Vec::new())
}

/// Re-walk, once each, the CUs `.gdb_index` names. Only used when
/// the CU walk enumerated nothing, so duplicates cannot arise
/// beyond a CU the walk already covered (deduped regardless).
fn merge_gdb_index_cus(parser: &mut Parser, index: &GdbIndex) {
    let mut tried = HashSet::new();
    let mut merged = false;
    for sym in &index.symbols {
        for cu_off in &sym.cu_offsets {
            if !tried.insert(*cu_off) {
                continue;
            }
            let Some(ctx) = parser.cus.iter().find(|c| c.offset == *cu_off).cloned() else {
                continue;
            };
            let Some(table) = parser.abbrevs.get(&ctx.abbrev_off).cloned() else {
                continue;
            };
            let (fl, il) = (parser.functions.len(), parser.inlined.len());
            let (mut str_base, mut addr_base) = (ctx.str_base, ctx.addr_base);
            let (mut rnglists_base, mut ranges_base, mut loclists_base, mut cu_base_addr) = (
                ctx.rnglists_base,
                ctx.ranges_base,
                ctx.loclists_base,
                ctx.cu_base_addr,
            );
            let res = parser.parse_children(
                ctx.die_pos,
                &table,
                ctx.addr_size,
                ctx.dwarf64,
                ctx.version,
                None,
                None,
                0,
                &mut str_base,
                &mut addr_base,
                &mut rnglists_base,
                &mut ranges_base,
                &mut loclists_base,
                &mut cu_base_addr,
                ctx.offset,
                ctx.end,
                None,
            );
            match res {
                Ok(_) => merged = true,
                Err(_) => {
                    parser.functions.truncate(fl);
                    parser.inlined.truncate(il);
                }
            }
        }
    }
    if merged {
        dedup_functions(parser);
    }
}

// === end accelerator tables ===

// === .debug_macro (DWARF5 6.3 / 7.23, Table 7.28; GNU .debug_macro) ===
//
// Verified against DWARF5 Table 7.28 (and the GNU/DWZ headers that
// adopted it): DW_MACRO_define 0x01, undef 0x02, start_file 0x03,
// end_file 0x04, define_strp 0x05, undef_strp 0x06, import 0x07,
// define_sup 0x08, undef_sup 0x09, import_sup 0x0a, define_strx 0x0b,
// undef_strx 0x0c, lo_user 0xe0, hi_user 0xff. The GNU .debug_macro
// extension (GCC -g3 with DWARF4) uses header version 4 and the
// DW_MACRO_GNU_* aliases for 0x01..=0x07 (define_indirect =
// define_strp, transparent_include = import); the DWZ multifile
// *_alt opcodes reuse 0x08..=0x0a. DWARF5 and GNU units differ only
// in the version number (5 vs 4), so both are accepted here.
//
// Unit header (DWARF5 6.3.1): version (uhalf), flags (*ubyte*, not a
// uhalf), then conditionally a debug_line_offset and an
// opcode_operands_table. Flag bit 0 picks the offset size (4 vs 8
// bytes) for this unit's strp/import operands and supersedes the
// `dwarf64` argument of [`parse_debug_macro`] (kept for callers that
// read it from their CU); bit 1 marks the debug_line_offset present;
// bit 2 (0x04) marks the opcode_operands_table present — a 1-byte
// opcode count, then per opcode a ULEB128 operand count and one
// DW_FORM byte per operand, which is how vendor (0xe0..=0xff) and
// other unknown opcodes are skipped.

/// One surviving macro definition from `.debug_macro`: `undef`
/// removes earlier definitions, a re-`define` replaces in place.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacroDef {
    /// Macro name, without any formal-parameter list.
    pub name: String,
    /// Definition text: for an object-like macro the text after the
    /// separating space; for a function-like macro the parameter
    /// list and definition (`"(x) (x+1)"`); empty when the define
    /// string carries no definition.
    pub value: String,
    /// Line operand of the `#define` entry (0 for command-line macros).
    pub line: u64,
    /// File index from the enclosing `DW_MACRO_start_file` entry (an
    /// index into the CU's `.debug_line` file table; 0 before the
    /// first `start_file` or outside any file). The file *name* is
    /// not resolved: the entry point is not handed the line tables.
    pub file: u64,
}

const MACRO_MAX_OPS: usize = 1_000_000;
const MACRO_MAX_IMPORT_DEPTH: usize = 8;
/// Cap on the `name=value` lines [`macro_load_messages`] emits.
pub const MACRO_LOAD_MESSAGE_LIMIT: usize = 64;

const DW_MACRO_DEFINE: u8 = 0x01;
const DW_MACRO_UNDEF: u8 = 0x02;
const DW_MACRO_START_FILE: u8 = 0x03;
const DW_MACRO_END_FILE: u8 = 0x04;
const DW_MACRO_DEFINE_STRP: u8 = 0x05;
const DW_MACRO_UNDEF_STRP: u8 = 0x06;
const DW_MACRO_IMPORT: u8 = 0x07;
const DW_MACRO_DEFINE_SUP: u8 = 0x08;
const DW_MACRO_UNDEF_SUP: u8 = 0x09;
const DW_MACRO_IMPORT_SUP: u8 = 0x0a;
const DW_MACRO_DEFINE_STRX: u8 = 0x0b;
const DW_MACRO_UNDEF_STRX: u8 = 0x0c;

#[derive(Default)]
struct MacroState {
    defs: Vec<Option<MacroDef>>,
    index: HashMap<String, usize>,
    file_stack: Vec<u64>,
    current_file: u64,
    ops: usize,
}

impl MacroState {
    fn define(&mut self, def: MacroDef) {
        if def.name.is_empty() {
            return;
        }
        if let Some(&i) = self.index.get(&def.name) {
            self.defs[i] = Some(def);
        } else {
            self.index.insert(def.name.clone(), self.defs.len());
            self.defs.push(Some(def));
        }
    }

    fn undef(&mut self, name: &str) {
        if let Some(i) = self.index.remove(name) {
            self.defs[i] = None;
        }
    }

    fn finish(self) -> Vec<MacroDef> {
        self.defs.into_iter().flatten().collect()
    }
}

/// Split a define string (DWARF5 6.3.2.2): the name, then either a
/// space and the definition, or — with no intervening space — a
/// `(params)` list and the definition, which stays in the value.
fn macro_split_define(text: &str) -> (String, String) {
    let text = text.trim_start();
    let first_space = text.find(|c: char| c.is_whitespace());
    if let Some(paren) = text.find('(') {
        if first_space.is_none_or(|s| paren < s) {
            return (
                text[..paren].to_string(),
                text[paren..].trim_start().to_string(),
            );
        }
    }
    match first_space {
        Some(i) => (text[..i].to_string(), text[i..].trim_start().to_string()),
        None => (text.to_string(), String::new()),
    }
}

fn macro_name_only(text: &str) -> String {
    macro_split_define(text).0
}

fn macro_read_offset(r: &mut Reader, offset_size: usize) -> Result<u64, String> {
    match offset_size {
        8 => r.u64(),
        _ => Ok(r.u32()? as u64),
    }
}

/// Null-terminated string that must terminate within the section
/// (unlike [`Reader::cstr`], which tolerates a truncated tail).
fn macro_cstr(r: &mut Reader) -> Result<String, String> {
    let start = r.pos;
    match r.bytes[start..].iter().position(|&b| b == 0) {
        Some(end) => {
            let s = String::from_utf8_lossy(&r.bytes[start..start + end]).into_owned();
            r.pos = start + end + 1;
            Ok(s)
        }
        None => Err("debug_macro: unterminated string".to_string()),
    }
}

/// Skip one operand of a vendor/unknown opcode, by the DW_FORM byte
/// in the header's opcode-operands table (DWARF5 6.3.1 forms only).
fn macro_skip_form(r: &mut Reader, form: u8, offset_size: usize) -> Result<(), String> {
    match form {
        0x03 => {
            let n = r.u16()? as usize; // DW_FORM_block2
            r.bytes(n)?;
        }
        0x04 => {
            let n = r.u32()? as usize; // DW_FORM_block4
            r.bytes(n)?;
        }
        0x09 => {
            let n = r.uleb()? as usize; // DW_FORM_block
            r.bytes(n)?;
        }
        0x0a => {
            let n = r.u8()? as usize; // DW_FORM_block1
            r.bytes(n)?;
        }
        0x0b | 0x0c => {
            r.u8()?; // DW_FORM_data1 / DW_FORM_flag
        }
        0x05 => {
            r.u16()?; // DW_FORM_data2
        }
        0x06 => {
            r.u32()?; // DW_FORM_data4
        }
        0x07 => {
            r.u64()?; // DW_FORM_data8
        }
        0x1e => {
            r.bytes(16)?; // DW_FORM_data16
        }
        0x0d => {
            r.sleb()?; // DW_FORM_sdata
        }
        0x0f | 0x1a => {
            r.uleb()?; // DW_FORM_udata / DW_FORM_strx
        }
        0x25 => {
            r.u8()?; // DW_FORM_strx1
        }
        0x26 => {
            r.u16()?; // DW_FORM_strx2
        }
        0x27 => {
            r.bytes(3)?; // DW_FORM_strx3
        }
        0x28 => {
            r.u32()?; // DW_FORM_strx4
        }
        0x08 => {
            macro_cstr(r)?; // DW_FORM_string
        }
        0x19 => {} // DW_FORM_flag_present: no bytes
        // DW_FORM_strp / DW_FORM_sec_offset / DW_FORM_line_strp /
        // DW_FORM_strp_sup.
        0x0e | 0x17 | 0x1f | 0x24 => {
            macro_read_offset(r, offset_size)?;
        }
        0x11 => {
            r.u8()?; // DW_FORM_ref1
        }
        0x12 => {
            r.u16()?; // DW_FORM_ref2
        }
        0x13 => {
            r.u32()?; // DW_FORM_ref4
        }
        0x14 => {
            r.u64()?; // DW_FORM_ref8
        }
        0x15 | 0x1b => {
            r.uleb()?; // DW_FORM_ref_udata / DW_FORM_addrx
        }
        0x10 => {
            macro_read_offset(r, offset_size)?; // DW_FORM_ref_addr
        }
        _ => return Err(format!("debug_macro: unsupported operand form 0x{form:x}")),
    }
    Ok(())
}

/// Parse one macro unit at `start`, applying entries to `state`
/// unless `apply` is false (a unit already applied via an import,
/// revisited by the top-level scan: walk it to its terminator
/// without re-applying). Returns the offset just past the 0
/// terminator. `chain` holds the unit offsets on the current import
/// path, so a self-import or import cycle stops instead of looping;
/// `imported` records every unit applied through an import.
#[allow(clippy::too_many_arguments)]
fn macro_parse_unit(
    section: &[u8],
    strtab: &[u8],
    start: usize,
    state: &mut MacroState,
    depth: usize,
    chain: &mut HashSet<usize>,
    imported: &mut HashSet<usize>,
    apply: bool,
    reset_file: bool,
) -> Result<usize, String> {
    let mut r = Reader::at(section, start);
    let version = r.u16()?;
    if version != 4 && version != 5 {
        return Err(format!("debug_macro: unsupported version {version}"));
    }
    let flags = r.u8()?;
    let offset_size = if flags & 0x01 != 0 { 8 } else { 4 };
    if flags & 0x02 != 0 {
        macro_read_offset(&mut r, offset_size)?; // debug_line_offset
    }
    let mut operands: HashMap<u8, Vec<u8>> = HashMap::new();
    if flags & 0x04 != 0 {
        let count = r.u8()? as usize;
        for _ in 0..count {
            let opcode = r.u8()?;
            let n = r.uleb()?;
            if n > 256 {
                return Err("debug_macro: operand table entry too large".to_string());
            }
            let mut forms = Vec::with_capacity(n as usize);
            for _ in 0..n {
                forms.push(r.u8()?);
            }
            operands.insert(opcode, forms);
        }
    }
    if apply && reset_file {
        state.current_file = 0;
        state.file_stack.clear();
    }
    loop {
        if state.ops >= MACRO_MAX_OPS {
            return Err("debug_macro: too many entries".to_string());
        }
        state.ops += 1;
        let op = r.u8()?;
        match op {
            0 => return Ok(r.pos),
            DW_MACRO_DEFINE | DW_MACRO_UNDEF => {
                let line = r.uleb()?;
                let text = macro_cstr(&mut r)?;
                if apply {
                    if op == DW_MACRO_DEFINE {
                        let (name, value) = macro_split_define(&text);
                        state.define(MacroDef {
                            name,
                            value,
                            line,
                            file: state.current_file,
                        });
                    } else {
                        state.undef(&macro_name_only(&text));
                    }
                }
            }
            DW_MACRO_DEFINE_STRP | DW_MACRO_UNDEF_STRP => {
                let line = r.uleb()?;
                let off = macro_read_offset(&mut r, offset_size)?;
                if apply {
                    let text = table_str(strtab, off);
                    if op == DW_MACRO_DEFINE_STRP {
                        let (name, value) = macro_split_define(&text);
                        state.define(MacroDef {
                            name,
                            value,
                            line,
                            file: state.current_file,
                        });
                    } else {
                        state.undef(&macro_name_only(&text));
                    }
                }
            }
            DW_MACRO_START_FILE => {
                r.uleb()?; // line of the #include
                let file = r.uleb()?;
                if apply {
                    state.file_stack.push(state.current_file);
                    state.current_file = file;
                }
            }
            DW_MACRO_END_FILE => {
                if apply {
                    state.current_file = state.file_stack.pop().unwrap_or(0);
                }
            }
            DW_MACRO_IMPORT => {
                let off = macro_read_offset(&mut r, offset_size)?;
                if apply {
                    if let Ok(target) = usize::try_from(off) {
                        if depth < MACRO_MAX_IMPORT_DEPTH
                            && target < section.len()
                            && !chain.contains(&target)
                        {
                            chain.insert(target);
                            imported.insert(target);
                            let _ = macro_parse_unit(
                                section,
                                strtab,
                                target,
                                state,
                                depth + 1,
                                chain,
                                imported,
                                true,
                                false,
                            );
                            chain.remove(&target);
                        }
                    }
                }
            }
            // Supplementary-file strings (DWARF5 *_sup) and the DWZ
            // *_alt spellings of the same codes: operands are
            // consumed, but the strings live in a file we do not
            // have, so no definition can be formed.
            DW_MACRO_DEFINE_SUP | DW_MACRO_UNDEF_SUP => {
                r.uleb()?;
                macro_read_offset(&mut r, offset_size)?;
            }
            DW_MACRO_IMPORT_SUP => {
                macro_read_offset(&mut r, offset_size)?;
            }
            // strx operands index .debug_str_offsets, which this
            // entry point is not handed: consume and skip.
            DW_MACRO_DEFINE_STRX | DW_MACRO_UNDEF_STRX => {
                r.uleb()?;
                r.uleb()?;
            }
            _ => {
                let Some(forms) = operands.get(&op) else {
                    return Err(format!("debug_macro: unknown opcode 0x{op:x}"));
                };
                let forms = forms.clone();
                for form in forms {
                    macro_skip_form(&mut r, form, offset_size)?;
                }
            }
        }
    }
}

/// Parse a whole `.debug_macro` section (DWARF5 version 5 units and
/// GNU version 4 units, DWARF5 6.3) against `.debug_str` (`strtab`,
/// for the `define_strp`/`undef_strp` forms) and return the macro
/// definitions still in effect at the end, in first-definition
/// order. `DW_MACRO_import` entries are replayed inline from their
/// offset in the same section (recursion depth capped at 8, cycles
/// cut by the offsets on the current import chain); a unit already
/// applied through an import is not re-applied when the sequential
/// scan later reaches it. File context comes from
/// `start_file`/`end_file` within the section and is recorded as a
/// file-table index (see [`MacroDef::file`]).
///
/// `dwarf64` is the caller's CU format hint. Each unit's own header
/// flag (bit 0) is authoritative for its offset sizes, so the hint
/// is not consulted beyond that; it is retained so callers can pass
/// their CU context unchanged. Malformed input yields the
/// definitions collected so far, never a panic.
///
/// `define_strx`/`undef_strx` (no `.debug_str_offsets` here) and the
/// supplementary-file forms (no supplementary `.debug_str`) are
/// consumed but produce no definition.
pub fn parse_debug_macro(section: &[u8], strtab: &[u8], dwarf64: bool) -> Vec<MacroDef> {
    let _ = dwarf64; // per-unit header flag wins; see above
    let mut state = MacroState::default();
    let mut chain: HashSet<usize> = HashSet::new();
    let mut imported: HashSet<usize> = HashSet::new();
    let mut pos = 0usize;
    while pos + 3 <= section.len() && state.ops < MACRO_MAX_OPS {
        chain.clear();
        chain.insert(pos);
        let apply = !imported.contains(&pos);
        match macro_parse_unit(
            section,
            strtab,
            pos,
            &mut state,
            0,
            &mut chain,
            &mut imported,
            apply,
            true,
        ) {
            Ok(next) => {
                if next <= pos {
                    break;
                }
                pos = next;
            }
            Err(_) => break,
        }
    }
    state.finish()
}

/// Load messages for a parsed `.debug_macro`: a summary line plus
/// one `[DWARF] macro name=value` line per surviving definition,
/// capped at [`MACRO_LOAD_MESSAGE_LIMIT`] definitions.
pub fn macro_load_messages(macros: &[MacroDef]) -> Vec<String> {
    let mut msgs = vec![format!("[DWARF] debug_macro: {} macro(s)", macros.len())];
    for m in macros.iter().take(MACRO_LOAD_MESSAGE_LIMIT) {
        msgs.push(format!("[DWARF] macro {}={}", m.name, m.value));
    }
    msgs
}

/// Surface a database's `.debug_macro` definitions on the existing
/// message channel: parses the section (see [`parse_debug_macro`])
/// and appends [`macro_load_messages`] to `db.load_messages`,
/// skipping lines already present. Returns the lines pushed, so a
/// caller can also fold them into its own log. Wire-in for
/// `symbols::apply` is one call alongside the DWARF block:
/// `msgs.extend(dwarf::apply_debug_macro(db));`
pub fn apply_debug_macro(db: &mut crate::model::Database) -> Vec<String> {
    let macro_section = section(db, "debug_macro");
    if macro_section.is_empty() {
        return Vec::new();
    }
    let macros = parse_debug_macro(macro_section, section(db, "debug_str"), false);
    let mut pushed = Vec::new();
    for msg in macro_load_messages(&macros) {
        if !db.load_messages.contains(&msg) {
            db.load_messages.push(msg.clone());
            pushed.push(msg);
        }
    }
    pushed
}

// === Separate debug files: .gnu_debuglink / .gnu_debugaltlink ===
//
// A stripped binary can carry a `.gnu_debuglink` section naming a
// separate debug file (`hello.debug` from `objcopy
// --only-keep-debug`) plus the CRC-32 of that file, and/or a
// `.gnu_debugaltlink` section naming a supplementary debug file
// plus that file's GNU build-id. The ELF loader stashes both
// sections in `debug_sections` (`src/formats/elf.rs`); when a
// database was built without the loader, the section is extracted
// from the main file here. Locate the debug file, verify it (CRC
// for debuglink, build-id for debugaltlink), parse its DWARF
// through the existing [`parse`] (on a synthetic database built
// from the external file's sections), and merge by address.

/// Parse a `.gnu_debuglink` section: a NUL-terminated file name,
/// padding to a 4-byte boundary, then the 4-byte little-endian
/// CRC-32 (see [`debug_file_crc`]) of the separate debug file.
/// Padding bytes are not checked.
pub fn parse_debuglink(bytes: &[u8]) -> Result<(String, u32), String> {
    let nul = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or("debuglink: no NUL terminator in file name")?;
    if nul == 0 {
        return Err("debuglink: empty file name".to_string());
    }
    let name = String::from_utf8_lossy(&bytes[..nul]).into_owned();
    let crc_pos = (nul + 1).div_ceil(4) * 4;
    let crc_bytes = bytes
        .get(crc_pos..crc_pos + 4)
        .ok_or("debuglink: truncated CRC")?;
    let crc = u32::from_le_bytes(crc_bytes.try_into().unwrap());
    Ok((name, crc))
}

/// Parse a `.gnu_debugaltlink` section: a NUL-terminated file name
/// immediately followed by the alternate debug file's GNU build-id
/// (no padding, unlike `.gnu_debuglink`; the build-id is the rest
/// of the section and, per binutils `readelf`/`dwz`, at least 20
/// bytes — the SHA-1 build-id size).
pub fn parse_debugaltlink(bytes: &[u8]) -> Result<(String, Vec<u8>), String> {
    let nul = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or("debugaltlink: no NUL terminator in file name")?;
    if nul == 0 {
        return Err("debugaltlink: empty file name".to_string());
    }
    let name = String::from_utf8_lossy(&bytes[..nul]).into_owned();
    let build_id = &bytes[nul + 1..];
    if build_id.len() < 20 {
        return Err(format!(
            "debugaltlink: build-id too short ({} bytes, need at least 20)",
            build_id.len()
        ));
    }
    Ok((name, build_id.to_vec()))
}

/// CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320), as used by
/// `.gnu_debuglink`. Local table implementation, no dependencies.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_update(0xffff_ffff, data) ^ 0xffff_ffff
}

fn crc32_update(mut state: u32, data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, entry) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *entry = c;
    }
    for &b in data {
        state = table[((state ^ b as u32) & 0xff) as usize] ^ (state >> 8);
    }
    state
}

pub fn crc32_debug_bytes(bytes: &[u8], crc_pos: Option<usize>) -> u32 {
    let mut state = 0xffff_ffff;
    state = match crc_pos.filter(|&p| p + 4 <= bytes.len()) {
        Some(pos) => {
            state = crc32_update(state, &bytes[..pos]);
            state = crc32_update(state, &[0, 0, 0, 0]);
            crc32_update(state, &bytes[pos + 4..])
        }
        None => crc32_update(state, bytes),
    };
    state ^ 0xffff_ffff
}

/// File offset of the CRC field inside `bytes`' own `.gnu_debuglink`
/// section, when it has one.
fn debuglink_crc_field_pos(bytes: &[u8]) -> Option<usize> {
    let sec = elf_sections(bytes)
        .ok()?
        .into_iter()
        .find(|s| s.name == ".gnu_debuglink")?;
    let name_len = sec.data.iter().position(|&b| b == 0)? + 1;
    let pos = sec.offset + name_len.div_ceil(4) * 4;
    (pos + 4 <= sec.offset + sec.data.len()).then_some(pos)
}

/// CRC-32 of a separate debug file, per the `.gnu_debuglink` rule:
/// IEEE CRC-32 over the whole file with the CRC field zeroed when
/// the file carries its own `.gnu_debuglink` section. A
/// `--only-keep-debug` file has no such section, so this is the
/// plain whole-file CRC (verified against binutils 2.42 objcopy:
/// the stored CRC `0xa79303ed` matched `crc32(hello.debug)`).
pub fn debug_file_crc(bytes: &[u8]) -> u32 {
    crc32_debug_bytes(bytes, debuglink_crc_field_pos(bytes))
}

struct ElfSectionRef<'a> {
    name: String,
    offset: usize,
    data: &'a [u8],
}

fn elf_u16(bytes: &[u8], le: bool, pos: usize) -> Option<u16> {
    let s = bytes.get(pos..)?.get(..2)?;
    Some(if le {
        u16::from_le_bytes(s.try_into().ok()?)
    } else {
        u16::from_be_bytes(s.try_into().ok()?)
    })
}

fn elf_u32(bytes: &[u8], le: bool, pos: usize) -> Option<u32> {
    let s = bytes.get(pos..)?.get(..4)?;
    Some(if le {
        u32::from_le_bytes(s.try_into().ok()?)
    } else {
        u32::from_be_bytes(s.try_into().ok()?)
    })
}

fn elf_u64(bytes: &[u8], le: bool, pos: usize) -> Option<u64> {
    let s = bytes.get(pos..)?.get(..8)?;
    Some(if le {
        u64::from_le_bytes(s.try_into().ok()?)
    } else {
        u64::from_be_bytes(s.try_into().ok()?)
    })
}

/// Minimal ELF32/ELF64 (either byte order) section-table reader for
/// separate debug files: section names, file offsets, and contents.
/// `SHT_NOBITS` sections (placeholders in `--only-keep-debug`
/// files) are skipped. Extended section numbering (`e_shnum` 0 /
/// `e_shstrndx` SHN_XINDEX, carried in section 0) is honoured.
fn elf_sections(bytes: &[u8]) -> Result<Vec<ElfSectionRef<'_>>, String> {
    if bytes.len() < 16 || bytes[..4] != [0x7f, b'E', b'L', b'F'] {
        return Err("elf sections: not an ELF file".to_string());
    }
    let is64 = match bytes[4] {
        1 => false,
        2 => true,
        _ => return Err("elf sections: bad EI_CLASS".to_string()),
    };
    let le = match bytes[5] {
        1 => true,
        2 => false,
        _ => return Err("elf sections: bad EI_DATA".to_string()),
    };
    if bytes.len() < if is64 { 64 } else { 52 } {
        return Err("elf sections: truncated ELF header".to_string());
    }
    let get = |f: fn(&[u8], bool, usize) -> Option<u64>, pos: usize| {
        f(bytes, le, pos).ok_or("elf sections: truncated ELF header")
    };
    let (shoff, shentsize_raw, shnum_raw, shstrndx_raw) = if is64 {
        (
            get(|b, l, p| elf_u64(b, l, p).map(|v| v), 40)?,
            elf_u16(bytes, le, 58).ok_or("elf sections: truncated ELF header")?,
            elf_u16(bytes, le, 60).ok_or("elf sections: truncated ELF header")?,
            elf_u16(bytes, le, 62).ok_or("elf sections: truncated ELF header")?,
        )
    } else {
        (
            u64::from(elf_u32(bytes, le, 32).ok_or("elf sections: truncated ELF header")?),
            elf_u16(bytes, le, 46).ok_or("elf sections: truncated ELF header")?,
            elf_u16(bytes, le, 48).ok_or("elf sections: truncated ELF header")?,
            elf_u16(bytes, le, 50).ok_or("elf sections: truncated ELF header")?,
        )
    };
    if shoff == 0 {
        return Err("elf sections: no section headers".to_string());
    }
    let min_entsize = if is64 { 64 } else { 40 };
    let shentsize = if shentsize_raw == 0 {
        min_entsize
    } else {
        shentsize_raw as usize
    };
    if shentsize < min_entsize {
        return Err("elf sections: bad section header size".to_string());
    }
    // (name offset, type, offset, size, link) for section `i`.
    let raw = |i: usize| -> Result<(u32, u32, u64, u64, u32), String> {
        let base = (shoff as usize)
            .checked_add(
                i.checked_mul(shentsize)
                    .ok_or("elf sections: bad section index")?,
            )
            .ok_or("elf sections: bad section index")?;
        if base > bytes.len() {
            return Err("elf sections: truncated section header".to_string());
        }
        let (name, ty, off, size, link) = if is64 {
            (
                elf_u32(bytes, le, base).ok_or("elf sections: truncated section header")?,
                elf_u32(bytes, le, base + 4).ok_or("elf sections: truncated section header")?,
                elf_u64(bytes, le, base + 24).ok_or("elf sections: truncated section header")?,
                elf_u64(bytes, le, base + 32).ok_or("elf sections: truncated section header")?,
                elf_u32(bytes, le, base + 40).ok_or("elf sections: truncated section header")?,
            )
        } else {
            (
                elf_u32(bytes, le, base).ok_or("elf sections: truncated section header")?,
                elf_u32(bytes, le, base + 4).ok_or("elf sections: truncated section header")?,
                u64::from(
                    elf_u32(bytes, le, base + 16)
                        .ok_or("elf sections: truncated section header")?,
                ),
                u64::from(
                    elf_u32(bytes, le, base + 20)
                        .ok_or("elf sections: truncated section header")?,
                ),
                elf_u32(bytes, le, base + 24).ok_or("elf sections: truncated section header")?,
            )
        };
        Ok((name, ty, off, size, link))
    };
    let sec0 = raw(0)?;
    let shnum = if shnum_raw == 0 {
        usize::try_from(sec0.3).map_err(|_| "elf sections: bad section count".to_string())?
    } else {
        shnum_raw as usize
    };
    if shnum > 1_000_000 {
        return Err("elf sections: too many sections".to_string());
    }
    let shstrndx = if shstrndx_raw == 0xffff {
        sec0.4 as usize
    } else {
        shstrndx_raw as usize
    };
    let mut raws = Vec::with_capacity(shnum);
    for i in 0..shnum {
        raws.push(raw(i)?);
    }
    let shstrtab: &[u8] = match raws.get(shstrndx) {
        Some(&(_, 8, _, _, _)) | None => &[],
        Some(&(_, _, off, size, _)) => {
            let start =
                usize::try_from(off).map_err(|_| "elf sections: truncated section-name table")?;
            let end = off
                .checked_add(size)
                .and_then(|e| usize::try_from(e).ok())
                .ok_or("elf sections: truncated section-name table")?;
            bytes
                .get(start..end)
                .ok_or("elf sections: truncated section-name table")?
        }
    };
    let mut out = Vec::new();
    for &(name_off, ty, off, size, _) in &raws {
        if ty == 8 {
            continue; // SHT_NOBITS: no file contents
        }
        let name = match shstrtab.get(name_off as usize..) {
            Some(s) => {
                let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                String::from_utf8_lossy(&s[..end]).into_owned()
            }
            None => String::new(),
        };
        if size == 0 {
            out.push(ElfSectionRef {
                name,
                offset: off as usize,
                data: &[],
            });
            continue;
        }
        let start = usize::try_from(off)
            .map_err(|_| format!("elf sections: bad offset for section '{name}'"))?;
        let end = off
            .checked_add(size)
            .and_then(|e| usize::try_from(e).ok())
            .ok_or_else(|| format!("elf sections: bad offset for section '{name}'"))?;
        let data = bytes
            .get(start..end)
            .ok_or_else(|| format!("elf sections: truncated section '{name}'"))?;
        out.push(ElfSectionRef {
            name,
            offset: start,
            data,
        });
    }
    Ok(out)
}

/// The debug sections of an ELF file's raw bytes, named as the ELF
/// loader names them for the main file (`debug_info`, `gdb_index`,
/// `gnu_debuglink`, ...): `.debug_*`, plus `.gnu_debuglink`,
/// `.gnu_debugaltlink`, `.gdb_index`, `.stab`/`.stabstr`, and
/// `.eh_frame*`.
pub fn extract_elf_debug_sections(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for sec in elf_sections(bytes)? {
        let keep = sec.name.starts_with(".debug_")
            || matches!(
                sec.name.as_str(),
                ".gnu_debuglink"
                    | ".gnu_debugaltlink"
                    | ".gdb_index"
                    | ".stab"
                    | ".stabstr"
                    | ".eh_frame"
                    | ".eh_frame_hdr"
            );
        if keep {
            out.push((
                sec.name.trim_start_matches('.').to_string(),
                sec.data.to_vec(),
            ));
        }
    }
    Ok(out)
}

/// Build-id by which a separate debug file is filed (see
/// [`find_debug_file`]), from the `[build-id] <hex>` load message
/// the ELF loader emits for `.note.gnu.build-id`. The loader does
/// not stash the note itself, so the message is the only source;
/// messages that are not even-length hex are skipped.
pub fn build_id_from_db(db: &crate::model::Database) -> Option<String> {
    db.load_messages.iter().find_map(|m| {
        let hex = m.strip_prefix("[build-id] ")?.trim();
        let valid =
            hex.len() >= 4 && hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit());
        valid.then(|| hex.to_ascii_lowercase())
    })
}

fn build_id_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// GNU build-id of ELF `bytes`: the descriptor of the first note of
/// its `.note.gnu.build-id` section, when that note is a well-formed
/// `NT_GNU_BUILD_ID` (type 3) owned by `"GNU"`. Note name/descriptor
/// padding follows the ELF class (4-byte for ELF32, 8-byte for
/// ELF64), matching the ELF loader's note walk.
pub fn elf_gnu_build_id(bytes: &[u8]) -> Option<Vec<u8>> {
    let sec = elf_sections(bytes)
        .ok()?
        .into_iter()
        .find(|s| s.name == ".note.gnu.build-id")?;
    let le = match bytes.get(5) {
        Some(1) => true,
        Some(2) => false,
        _ => return None,
    };
    let align = match bytes.get(4) {
        Some(1) => 4usize,
        Some(2) => 8usize,
        _ => return None,
    };
    let data = sec.data;
    let namesz = usize::try_from(elf_u32(data, le, 0)?).ok()?;
    let descsz = usize::try_from(elf_u32(data, le, 4)?).ok()?;
    let ty = elf_u32(data, le, 8)?;
    let name_end = 12usize.checked_add(namesz)?;
    let desc_start = name_end.div_ceil(align) * align;
    let name = data.get(12..name_end)?;
    let owner = match name.iter().position(|&b| b == 0) {
        Some(end) => &name[..end],
        None => name,
    };
    let desc = data.get(desc_start..desc_start.checked_add(descsz)?)?;
    (ty == 3 && owner == b"GNU").then(|| desc.to_vec())
}

/// Candidate paths for a separate debug file, in search order:
/// (1) the link name next to the main file (or itself, if the link
/// name is absolute), (2) `<main dir>/.debug/<name>`, (3)
/// `/usr/lib/debug/<main dir>/<name>`, and when `build_id` (hex) is
/// given, (4) `/usr/lib/debug/.build-id/<xx>/<rest>.debug`.
pub fn debug_file_candidates(
    main_path: &std::path::Path,
    link_name: &str,
    build_id: Option<&str>,
) -> Vec<std::path::PathBuf> {
    use std::path::Path;
    let link = Path::new(link_name);
    let file_name = link
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from(link_name));
    let dir = main_path.parent().filter(|p| !p.as_os_str().is_empty());
    let mut out = Vec::new();
    if link.is_absolute() {
        out.push(link.to_path_buf());
    } else {
        match dir {
            Some(d) => {
                out.push(d.join(link));
                out.push(d.join(".debug").join(&file_name));
            }
            None => {
                out.push(link.to_path_buf());
                out.push(Path::new(".debug").join(&file_name));
            }
        }
        if let Some(d) = dir {
            let stripped = d.strip_prefix("/").unwrap_or(d);
            out.push(Path::new("/usr/lib/debug").join(stripped).join(&file_name));
        }
    }
    if let Some(hex) = build_id
        .filter(|h| h.len() >= 4 && h.len() % 2 == 0 && h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        let hex = hex.to_ascii_lowercase();
        let (xx, rest) = hex.split_at(2);
        out.push(
            Path::new("/usr/lib/debug/.build-id")
                .join(xx)
                .join(format!("{rest}.debug")),
        );
    }
    out
}

/// First existing candidate from [`debug_file_candidates`].
pub fn find_debug_file(
    main_path: &std::path::Path,
    link_name: &str,
    build_id: Option<&str>,
) -> Option<std::path::PathBuf> {
    debug_file_candidates(main_path, link_name, build_id)
        .into_iter()
        .find(|p| p.is_file())
}

fn push_external_message(_db: &mut crate::model::Database, msg: String, out: &mut Vec<String>) {
    // Returned only: callers (symbols::apply via formats::load) append
    // the returned lines to db.load_messages.
    if !out.contains(&msg) {
        out.push(msg);
    }
}

/// Contents of a `.gnu_*link` section: from `debug_sections` when a
/// loader stashed the section there (under any of `stash_keys`),
/// else extracted from the main file at `main_path`.
fn link_section_bytes(
    db: &crate::model::Database,
    main_path: Option<&std::path::Path>,
    section_name: &str,
    stash_keys: &[&str],
) -> Option<Vec<u8>> {
    if let Some((_, data)) = db
        .debug_sections
        .iter()
        .find(|(n, _)| stash_keys.contains(&n.as_str()))
    {
        return Some(data.clone());
    }
    let bytes = std::fs::read(main_path?).ok()?;
    elf_sections(&bytes)
        .ok()?
        .into_iter()
        .find(|s| s.name == section_name)
        .map(|s| s.data.to_vec())
}

fn debuglink_bytes(
    db: &crate::model::Database,
    main_path: Option<&std::path::Path>,
) -> Option<Vec<u8>> {
    link_section_bytes(
        db,
        main_path,
        ".gnu_debuglink",
        &["gnu_debuglink", ".gnu_debuglink", "debuglink"],
    )
}

fn debugaltlink_bytes(
    db: &crate::model::Database,
    main_path: Option<&std::path::Path>,
) -> Option<Vec<u8>> {
    link_section_bytes(
        db,
        main_path,
        ".gnu_debugaltlink",
        &["gnu_debugaltlink", ".gnu_debugaltlink", "debugaltlink"],
    )
}

/// Merge external DWARF subprograms/line rows into `db` by address:
/// an external subprogram renames a `sub_` function at its address
/// and copies its locals/locations over; line rows fill addresses
/// not already known. Returns (renamed, locals added, locations
/// added, line rows added).
fn merge_external_dwarf(
    db: &mut crate::model::Database,
    funcs: &[DwarfFunction],
    line_info: &HashMap<u64, String>,
) -> (usize, usize, usize, usize) {
    let mut renamed = 0usize;
    let mut locals_added = 0usize;
    let mut locations_added = 0usize;
    for df in funcs {
        let Some(idx) = db.function_index_exact(df.addr) else {
            continue;
        };
        let f = &mut db.functions[idx];
        if f.name.starts_with("sub_") && !df.name.is_empty() && f.name != df.name {
            f.name = df.name.clone();
            renamed += 1;
        }
        let mut names = df.params.clone();
        names.extend(df.locals.iter().cloned());
        for loc in &names {
            if !f.debug_locals.contains(loc) {
                f.debug_locals.push(loc.clone());
                locals_added += 1;
            }
        }
        for (name, loc) in df.param_locations.iter().chain(&df.local_locations) {
            if f.debug_locals.iter().any(|s| s == name) {
                let entry = format!("{name}@{loc}");
                if !f.debug_locals.contains(&entry) {
                    f.debug_locals.push(entry);
                    locations_added += 1;
                }
            }
        }
        db.dwarf_frame
            .insert(df.addr, DwarfFrameInfo::from_function(df));
    }
    let mut lines_added = 0usize;
    for (addr, line) in line_info {
        if !db.line_info.contains_key(addr) {
            db.line_info.insert(*addr, line.clone());
            lines_added += 1;
        }
    }
    (renamed, locals_added, locations_added, lines_added)
}

/// Extract, parse and merge the DWARF of external debug file
/// `bytes` (at `debug_path`, reached via a link section labelled
/// `label`); on success returns its subprogram count and the merge
/// stats from [`merge_external_dwarf`] for the caller's summary.
fn parse_and_merge_external(
    db: &mut crate::model::Database,
    label: &str,
    debug_path: &std::path::Path,
    bytes: &[u8],
    out: &mut Vec<String>,
) -> Option<(usize, (usize, usize, usize, usize))> {
    let sections = match extract_elf_debug_sections(bytes) {
        Ok(s) => s,
        Err(e) => {
            push_external_message(
                db,
                format!("[DWARF] {label} {}: {e}", debug_path.display()),
                out,
            );
            return None;
        }
    };
    let mut ext_db = crate::model::Database::new("", "");
    ext_db.debug_sections = sections;
    let (funcs, _inlined, line_info) = match parse(&ext_db) {
        Ok(v) => v,
        Err(e) => {
            push_external_message(
                db,
                format!(
                    "[DWARF] {label} {}: parse failed: {e}",
                    debug_path.display()
                ),
                out,
            );
            return None;
        }
    };
    let stats = merge_external_dwarf(db, &funcs, &line_info);
    Some((funcs.len(), stats))
}

/// Apply separate-debug-file DWARF named by the main file's
/// `.gnu_debuglink` section: locate the debug file (see
/// [`find_debug_file`]; the build-id comes from [`build_id_from_db`]),
/// require its CRC to match [`debug_file_crc`] (a mismatch is
/// reported and the file skipped), parse it with [`parse`], and
/// merge by address: an external subprogram renames a `sub_`
/// function at its address and copies its locals/locations over;
/// line rows fill addresses not already known. Inlined entries are
/// not merged here (the in-binary DWARF pass in `symbols::apply`
/// owns those). Returns log lines; silent when the main file has no
/// `.gnu_debuglink` at all. `main_path` falls back to `db.path`.
/// Called by `symbols::apply` after its DWARF block.
pub fn apply_external_debuglink(
    db: &mut crate::model::Database,
    main_path: Option<&std::path::Path>,
) -> Vec<String> {
    let mut msgs = Vec::new();
    let main_path_buf = main_path
        .map(std::path::Path::to_path_buf)
        .or_else(|| db.path.clone());
    let Some(link_bytes) = debuglink_bytes(db, main_path_buf.as_deref()) else {
        return msgs;
    };
    let (link_name, expected_crc) = match parse_debuglink(&link_bytes) {
        Ok(v) => v,
        Err(e) => {
            push_external_message(
                db,
                format!("[DWARF] .gnu_debuglink parse failed: {e}"),
                &mut msgs,
            );
            return msgs;
        }
    };
    let Some(main_path) = main_path_buf.as_deref() else {
        push_external_message(
            db,
            format!("[DWARF] .gnu_debuglink {link_name}: no main file path to search from"),
            &mut msgs,
        );
        return msgs;
    };
    let build_id = build_id_from_db(db);
    let Some(debug_path) = find_debug_file(main_path, &link_name, build_id.as_deref()) else {
        push_external_message(
            db,
            format!(
                "[DWARF] .gnu_debuglink '{link_name}' not found next to {}, in .debug/, under /usr/lib/debug, or by build-id",
                main_path.display()
            ),
            &mut msgs,
        );
        return msgs;
    };
    let bytes = match std::fs::read(&debug_path) {
        Ok(b) => b,
        Err(e) => {
            push_external_message(
                db,
                format!(
                    "[DWARF] .gnu_debuglink {}: read failed: {e}",
                    debug_path.display()
                ),
                &mut msgs,
            );
            return msgs;
        }
    };
    let computed_crc = debug_file_crc(&bytes);
    if computed_crc != expected_crc {
        push_external_message(
            db,
            format!(
                "[DWARF] .gnu_debuglink CRC mismatch for {}: stored {expected_crc:08x}, computed {computed_crc:08x}; external DWARF skipped",
                debug_path.display()
            ),
            &mut msgs,
        );
        return msgs;
    }
    let Some((subprograms, (renamed, locals_added, locations_added, lines_added))) =
        parse_and_merge_external(db, ".gnu_debuglink", &debug_path, &bytes, &mut msgs)
    else {
        return msgs;
    };
    push_external_message(
        db,
        format!(
            "[DWARF] .gnu_debuglink {} -> {} (CRC {expected_crc:08x} ok): {} subprograms ({} renamed, {} locals, {} locations), {} line rows",
            link_name,
            debug_path.display(),
            subprograms,
            renamed,
            locals_added,
            locations_added,
            lines_added
        ),
        &mut msgs,
    );
    msgs
}

/// Apply supplementary debug-file DWARF named by the main file's
/// `.gnu_debugaltlink` section ([`parse_debugaltlink`]): locate the
/// alternate file (see [`find_debug_file`], with the altlink
/// build-id as the `/usr/lib/debug/.build-id/<xx>/<rest>.debug`
/// search key), require its `.note.gnu.build-id` (see
/// [`elf_gnu_build_id`]) to equal the altlink build-id (a mismatch
/// is reported and the file skipped), then parse and merge exactly
/// like [`apply_external_debuglink`]. Independent of the debuglink
/// pass: applied whether or not a debuglink file was found.
/// Returns log lines; silent when the main file has no
/// `.gnu_debugaltlink` at all. `main_path` falls back to `db.path`.
pub fn apply_external_debugaltlink(
    db: &mut crate::model::Database,
    main_path: Option<&std::path::Path>,
) -> Vec<String> {
    let mut msgs = Vec::new();
    let main_path_buf = main_path
        .map(std::path::Path::to_path_buf)
        .or_else(|| db.path.clone());
    let Some(link_bytes) = debugaltlink_bytes(db, main_path_buf.as_deref()) else {
        return msgs;
    };
    let (link_name, expected_id) = match parse_debugaltlink(&link_bytes) {
        Ok(v) => v,
        Err(e) => {
            push_external_message(
                db,
                format!("[DWARF] .gnu_debugaltlink parse failed: {e}"),
                &mut msgs,
            );
            return msgs;
        }
    };
    let Some(main_path) = main_path_buf.as_deref() else {
        push_external_message(
            db,
            format!("[DWARF] .gnu_debugaltlink {link_name}: no main file path to search from"),
            &mut msgs,
        );
        return msgs;
    };
    let expected_hex = build_id_hex(&expected_id);
    let Some(debug_path) = find_debug_file(main_path, &link_name, Some(&expected_hex)) else {
        push_external_message(
            db,
            format!(
                "[DWARF] .gnu_debugaltlink '{link_name}' not found next to {}, in .debug/, under /usr/lib/debug, or by build-id",
                main_path.display()
            ),
            &mut msgs,
        );
        return msgs;
    };
    let bytes = match std::fs::read(&debug_path) {
        Ok(b) => b,
        Err(e) => {
            push_external_message(
                db,
                format!(
                    "[DWARF] .gnu_debugaltlink {}: read failed: {e}",
                    debug_path.display()
                ),
                &mut msgs,
            );
            return msgs;
        }
    };
    match elf_gnu_build_id(&bytes) {
        Some(actual) if actual == expected_id => {}
        Some(actual) => {
            push_external_message(
                db,
                format!(
                    "[DWARF] .gnu_debugaltlink build-id mismatch for {}: section names {}, file carries {}; external DWARF skipped",
                    debug_path.display(),
                    expected_hex,
                    build_id_hex(&actual)
                ),
                &mut msgs,
            );
            return msgs;
        }
        None => {
            push_external_message(
                db,
                format!(
                    "[DWARF] .gnu_debugaltlink build-id mismatch for {}: section names {}, file has no .note.gnu.build-id; external DWARF skipped",
                    debug_path.display(),
                    expected_hex
                ),
                &mut msgs,
            );
            return msgs;
        }
    }
    let Some((subprograms, (renamed, locals_added, locations_added, lines_added))) =
        parse_and_merge_external(db, ".gnu_debugaltlink", &debug_path, &bytes, &mut msgs)
    else {
        return msgs;
    };
    push_external_message(
        db,
        format!(
            "[DWARF] .gnu_debugaltlink {} -> {} (build-id {expected_hex} ok): {} subprograms ({} renamed, {} locals, {} locations), {} line rows",
            link_name,
            debug_path.display(),
            subprograms,
            renamed,
            locals_added,
            locations_added,
            lines_added
        ),
        &mut msgs,
    );
    msgs
}

// === .debug_rnglists (DWARF5 6.1.1.4, entry encodings Table 7.25) ===
// === and .debug_ranges (DWARF4) ===
//
// Range-list entry kinds (Table 7.25): DW_RLE_end_of_list 0x00,
// base_addressx 0x01 (ULEB128 index into .debug_addr), startx_endx
// 0x02 (two ULEB128 indices), startx_length 0x03 (index + ULEB128
// length), offset_pair 0x04 (two ULEB128 offsets from the current
// base), base_address 0x05 (address), start_end 0x06 (two addresses),
// start_length 0x07 (address + ULEB128 length). Note 0x06 is
// start_end; base_addressx is 0x01. The current base starts at the
// caller-supplied CU base (DW_AT_low_pc) and is reset by
// base_address/base_addressx entries within the same list.
//
// `.debug_ranges` lists are (begin, end) address pairs terminated by
// (0, 0); the pairs are offsets from the applicable base (the CU base
// by default, reset by a base-selection entry whose begin is the
// all-ones address for the address size).

/// One recovered range list: `offset` is the section offset of its
/// first entry byte, `entries` the absolute `(begin, end)` pairs in
/// list order (zero-length entries preserved, inverted ones dropped
/// with their list in the strict single-list parser).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RngList {
    pub offset: u64,
    pub entries: Vec<(u64, u64)>,
}

const RNG_MAX_LISTS: usize = 1_000_000;
const RNG_MAX_ENTRIES: usize = 1_000_000;

/// `(addr, size)` for a subprogram/inlined DIE: the low/high pair when
/// present (size filled from the ranges when high is missing), else
/// the span of the lowest contiguous run of `ranges` (`ranges_span`).
fn die_bounds(low: Option<u64>, high: Option<u64>, ranges: &[(u64, u64)]) -> Option<(u64, u64)> {
    match low {
        Some(addr) => {
            let mut size = match high {
                Some(h) if h > addr => h - addr,
                Some(h) => h,
                None => 0,
            };
            if size == 0 {
                if let Some(max_end) = ranges.iter().map(|r| r.1).max() {
                    if max_end > addr {
                        size = max_end - addr;
                    }
                }
            }
            Some((addr, size))
        }
        None => ranges_span(ranges),
    }
}

/// `(addr, size)` spanned by a range list alone: the lowest start,
/// extended to the furthest end while the sorted ranges overlap or
/// adjoin. Disjoint later ranges do not extend `size` (they remain in
/// `DwarfFunction::ranges`); a fully contiguous list spans min..max.
fn ranges_span(ranges: &[(u64, u64)]) -> Option<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = ranges.iter().copied().filter(|r| r.1 >= r.0).collect();
    sorted.sort_unstable();
    let first = *sorted.first()?;
    let mut end = first.1;
    for r in &sorted[1..] {
        if r.0 > end {
            return Some((first.0, first.1 - first.0));
        }
        end = end.max(r.1);
    }
    Some((first.0, end - first.0))
}

/// Candidate section offsets for a sec_offset range value: relative
/// to `base` first (when nonzero), then absolute. Callers validate by
/// strictly parsing at each candidate.
fn sec_offset_candidates(value: u64, base: u64) -> Vec<u64> {
    let mut out = Vec::with_capacity(2);
    if base != 0 {
        if let Some(v) = base.checked_add(value) {
            out.push(v);
        }
    }
    if !out.contains(&value) {
        out.push(value);
    }
    out
}

fn rng_read_word(bytes: &[u8], pos: usize, word: usize) -> Option<u64> {
    let raw = bytes.get(pos..pos.checked_add(word)?)?;
    let mut v: u64 = 0;
    for (i, b) in raw.iter().enumerate() {
        v |= (*b as u64) << (8 * i);
    }
    Some(v)
}

/// `.debug_addr` entry `index` for a CU `addr_base`, or `None` when
/// the index is out of range (the entry is then skipped).
fn rng_addrx(addr_tab: &[u8], addr_base: u64, index: u64, addr_size: u8) -> Option<u64> {
    let at = addr_base.checked_add(index.checked_mul(addr_size as u64)?)?;
    rng_read_word(addr_tab, usize::try_from(at).ok()?, addr_size as usize)
}

/// Parse one rnglists list at `start`, bounded by `end`, resolving
/// `*_x` entries through `addr_tab`/`addr_base` (unresolvable ones
/// are consumed and skipped, and a missed `base_addressx` leaves the
/// base unchanged) and `offset_pair` entries from `base_addr` (reset
/// by base entries). Returns entries and the offset past the
/// terminating `DW_RLE_end_of_list`, or `None` on truncation, an
/// unknown kind, an inverted pair, or the entry cap.
fn rng_parse_one(
    section: &[u8],
    start: usize,
    end: usize,
    addr_size: u8,
    addr_tab: &[u8],
    addr_base: u64,
    base_addr: u64,
) -> Option<(Vec<(u64, u64)>, usize)> {
    if !matches!(addr_size, 2 | 4 | 8) || start > end || end > section.len() {
        return None;
    }
    let mut r = Reader::at(section.get(..end)?, start);
    let mut base = base_addr;
    let mut entries: Vec<(u64, u64)> = Vec::new();
    loop {
        if r.pos >= end || entries.len() > RNG_MAX_ENTRIES {
            return None;
        }
        match r.u8().ok()? {
            0x00 => return Some((entries, r.pos)),
            0x01 => {
                // DW_RLE_base_addressx
                let idx = r.uleb().ok()?;
                if let Some(a) = rng_addrx(addr_tab, addr_base, idx, addr_size) {
                    base = a;
                }
            }
            0x02 => {
                // DW_RLE_startx_endx
                let s_idx = r.uleb().ok()?;
                let e_idx = r.uleb().ok()?;
                let s = rng_addrx(addr_tab, addr_base, s_idx, addr_size);
                let e = rng_addrx(addr_tab, addr_base, e_idx, addr_size);
                if let (Some(s), Some(e)) = (s, e) {
                    if e < s {
                        return None;
                    }
                    entries.push((s, e));
                }
            }
            0x03 => {
                // DW_RLE_startx_length
                let s_idx = r.uleb().ok()?;
                let len = r.uleb().ok()?;
                if let Some(s) = rng_addrx(addr_tab, addr_base, s_idx, addr_size) {
                    entries.push((s, s.saturating_add(len)));
                }
            }
            0x04 => {
                // DW_RLE_offset_pair
                let b = r.uleb().ok()?;
                let e = r.uleb().ok()?;
                if e < b {
                    return None;
                }
                entries.push((base.saturating_add(b), base.saturating_add(e)));
            }
            0x05 => {
                // DW_RLE_base_address
                base = r.addr(addr_size).ok()?;
            }
            0x06 => {
                // DW_RLE_start_end
                let s = r.addr(addr_size).ok()?;
                let e = r.addr(addr_size).ok()?;
                if e < s {
                    return None;
                }
                entries.push((s, e));
            }
            0x07 => {
                // DW_RLE_start_length
                let s = r.addr(addr_size).ok()?;
                let len = r.uleb().ok()?;
                entries.push((s, s.saturating_add(len)));
            }
            _ => return None,
        }
    }
}

/// Strict single-list parse used for DIE wiring: the whole section is
/// the bound, so a candidate offset must still terminate cleanly.
fn rnglist_entries_at(
    section: &[u8],
    start: u64,
    addr_size: u8,
    addr_tab: &[u8],
    addr_base: u64,
    base_addr: u64,
) -> Option<Vec<(u64, u64)>> {
    rng_parse_one(
        section,
        usize::try_from(start).ok()?,
        section.len(),
        addr_size,
        addr_tab,
        addr_base,
        base_addr,
    )
    .map(|(entries, _)| entries)
}

struct RngUnit {
    end: usize,
    addr_size: u8,
    offsets_table_pos: usize,
    offsets: Vec<u64>,
    lists_start: usize,
}

/// Parse one `.debug_rnglists` contribution header at `pos`:
/// unit_length, version (5), address_size, segment_selector_size
/// (must be 0), offsets_count, then that many offset-size entries,
/// each relative to the start of the offsets table. The header's
/// address size wins; `addr_size_hint` (the CU's) is the fallback
/// when the header byte is not 2/4/8.
fn rng_parse_header(section: &[u8], pos: usize, addr_size_hint: u8) -> Option<RngUnit> {
    let mut r = Reader::at(section, pos);
    let first = r.u32().ok()?;
    let dwarf64 = first == 0xffff_ffff;
    let unit_len = if dwarf64 { r.u64().ok()? } else { first as u64 };
    let end = (r.pos as u64)
        .checked_add(unit_len)
        .and_then(|v| usize::try_from(v).ok())?;
    if end > section.len() {
        return None;
    }
    let version = r.u16().ok()?;
    let header_addr_size = r.u8().ok()?;
    let segment_size = r.u8().ok()?;
    if version != 5 || segment_size != 0 {
        return None;
    }
    let addr_size = match header_addr_size {
        2 | 4 | 8 => header_addr_size,
        _ => match addr_size_hint {
            2 | 4 | 8 => addr_size_hint,
            _ => return None,
        },
    };
    let offsets_count = r.u32().ok()? as usize;
    let word = if dwarf64 { 8usize } else { 4usize };
    let offsets_table_pos = r.pos;
    let lists_start = offsets_table_pos.checked_add(offsets_count.checked_mul(word)?)?;
    if lists_start > end {
        return None;
    }
    let mut offsets = Vec::with_capacity(offsets_count);
    for i in 0..offsets_count {
        offsets.push(rng_read_word(section, offsets_table_pos + i * word, word)?);
    }
    Some(RngUnit {
        end,
        addr_size,
        offsets_table_pos,
        offsets,
        lists_start,
    })
}

/// Parse a whole `.debug_rnglists` section into its range lists,
/// sorted by section offset and deduplicated. Lists are found both
/// by the sequential scan from each contribution's first list (the
/// DW_FORM_sec_offset case, including an empty offsets table) and
/// through each contribution's offsets table (DW_FORM_rnglistx).
///
/// No `.debug_addr` or CU base is available here, so `DW_RLE_*x`
/// entries are consumed and skipped and a missed `base_addressx`
/// leaves the base unchanged; `offset_pair` entries therefore use
/// base 0 unless a `base_address` entry precedes them in the same
/// list. Use [`parse_rnglists_resolved`] for absolute results.
/// Malformed input yields the lists collected so far.
pub fn parse_rnglists(section: &[u8], dwarf64: bool, addr_size: u8) -> Vec<RngList> {
    parse_rnglists_resolved(section, dwarf64, addr_size, &[], 0, 0)
}

/// [`parse_rnglists`] with `.debug_addr` resolution: `*_x` entries
/// resolve through `addr_tab[addr_base + index * addr_size]`, and
/// `offset_pair` entries start from `base_addr` (the CU's
/// DW_AT_low_pc). `dwarf64` is the caller's CU format; each unit's
/// initial-length marker is authoritative for its own header.
pub fn parse_rnglists_resolved(
    section: &[u8],
    dwarf64: bool,
    addr_size: u8,
    addr_tab: &[u8],
    addr_base: u64,
    base_addr: u64,
) -> Vec<RngList> {
    let _ = dwarf64; // per-unit marker wins; see rng_parse_header
    let mut out: Vec<RngList> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let mut pos = 0usize;
    while pos < section.len() && out.len() < RNG_MAX_LISTS {
        let Some(unit) = rng_parse_header(section, pos, addr_size) else {
            break;
        };
        let mut lp = unit.lists_start;
        while lp < unit.end && out.len() < RNG_MAX_LISTS {
            match rng_parse_one(
                section,
                lp,
                unit.end,
                unit.addr_size,
                addr_tab,
                addr_base,
                base_addr,
            ) {
                Some((entries, next)) if next > lp => {
                    if seen.insert(lp) {
                        out.push(RngList {
                            offset: lp as u64,
                            entries,
                        });
                    }
                    lp = next;
                }
                _ => break,
            }
        }
        for &rel in &unit.offsets {
            let start = match usize::try_from(rel)
                .ok()
                .and_then(|r| unit.offsets_table_pos.checked_add(r))
            {
                Some(s) => s,
                None => continue,
            };
            if start < unit.end && !seen.contains(&start) {
                if let Some((entries, _)) = rng_parse_one(
                    section,
                    start,
                    unit.end,
                    unit.addr_size,
                    addr_tab,
                    addr_base,
                    base_addr,
                ) {
                    seen.insert(start);
                    out.push(RngList {
                        offset: start as u64,
                        entries,
                    });
                }
            }
        }
        if unit.end <= pos {
            break;
        }
        pos = unit.end;
    }
    out.sort_by_key(|l| l.offset);
    out
}

fn ranges_parse_one(
    section: &[u8],
    start: usize,
    end: usize,
    addr_size: u8,
    base_addr: u64,
) -> Option<(Vec<(u64, u64)>, usize)> {
    if !matches!(addr_size, 2 | 4 | 8) || start > end || end > section.len() {
        return None;
    }
    let mut r = Reader::at(section.get(..end)?, start);
    let all_ones: u64 = match addr_size {
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    };
    let mut base = base_addr;
    let mut entries: Vec<(u64, u64)> = Vec::new();
    loop {
        let begin = r.addr(addr_size).ok()?;
        let ending = r.addr(addr_size).ok()?;
        if begin == 0 && ending == 0 {
            return Some((entries, r.pos));
        }
        if begin == all_ones {
            base = ending;
            continue;
        }
        if ending < begin {
            return None;
        }
        entries.push((base.saturating_add(begin), base.saturating_add(ending)));
        if entries.len() > RNG_MAX_ENTRIES {
            return None;
        }
    }
}

fn ranges_entries_at(
    section: &[u8],
    start: u64,
    addr_size: u8,
    base_addr: u64,
) -> Option<Vec<(u64, u64)>> {
    ranges_parse_one(
        section,
        usize::try_from(start).ok()?,
        section.len(),
        addr_size,
        base_addr,
    )
    .map(|(entries, _)| entries)
}

/// Parse a whole `.debug_ranges` section (DWARF4) into its lists in
/// section order: `(begin, end)` pairs terminated by `(0, 0)`, taken
/// as offsets from the applicable base (`base_addr`, normally the
/// CU's DW_AT_low_pc, reset by all-ones base-selection entries).
/// A malformed list ends the parse; lists collected so far survive.
pub fn parse_debug_ranges(section: &[u8], addr_size: u8, base_addr: u64) -> Vec<RngList> {
    let mut out: Vec<RngList> = Vec::new();
    let mut pos = 0usize;
    while pos < section.len() && out.len() < RNG_MAX_LISTS {
        match ranges_parse_one(section, pos, section.len(), addr_size, base_addr) {
            Some((entries, next)) if next > pos => {
                out.push(RngList {
                    offset: pos as u64,
                    entries,
                });
                pos = next;
            }
            _ => break,
        }
    }
    out
}

// === .debug_loclists (DWARF5) and .debug_loc (DWARF4 and earlier) ===
//
// Location-list entry kinds (DWARF5 Table 7.10): end_of_list 0x00,
// base_addressx 0x01 (ULEB128 index into .debug_addr), startx_endx
// 0x02 (two ULEB128 indices), startx_length 0x03 (index + ULEB128
// length), offset_pair 0x04 (two ULEB128 offsets from the current
// base), default_location 0x05 (counted location description only),
// base_address 0x06 (address), start_end 0x07 (two addresses),
// start_length 0x08 (address + ULEB128 length). Bounded entries are
// followed by a counted location description (ULEB128 length + bytes).
// The current base starts at the caller-supplied CU base
// (DW_AT_low_pc) and is reset by base_address/base_addressx entries
// within the same list.
//
// `.debug_loclists` contributions carry the same header shape as
// `.debug_rnglists`: unit_length, version (5), address_size,
// segment_selector_size (must be 0), offsets_count, then that many
// offset-size table entries relative to the table's first byte
// (`DW_AT_loclists_base` points at the table).
//
// `.debug_loc` lists are headerless: two address offsets, a u16
// length and the location bytes per entry, terminated by a (0, 0)
// pair; a begin of the all-ones address selects a new base.

/// One bounded location-list entry: the absolute `(begin, end)`
/// range it is valid for and its raw location description bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocEntry {
    pub begin: u64,
    pub end: u64,
    pub location: Vec<u8>,
}

/// One recovered location list: `offset` is the section offset of
/// its first entry byte, `entries` the bounded entries in list
/// order, and `default_location` the `DW_LLE_default_location`
/// payload when present (valid where no bounded entry applies).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocList {
    pub offset: u64,
    pub entries: Vec<LocEntry>,
    pub default_location: Option<Vec<u8>>,
}

/// Evaluate a parsed location list at `pc`: the entry covering
/// `pc` (`begin <= pc < end`) wins, then
/// the list's default location, then its first entry, so a list
/// naming no range covering `pc` still surfaces its location. The
/// selected raw expression goes through the same decoder as a
/// plain `DW_AT_location` block ([`decode_location_sized`]), so
/// `name@loc` surfacing from `local_locations` is uniform. Lists
/// come from [`parse_debug_loc`] (DWARF4 and earlier) or
/// [`parse_loclists`]/[`parse_loclists_resolved`] (DWARF5).
pub fn eval_loc_list(list: &LocList, pc: u64, addr_size: u8) -> Option<String> {
    loclist_location(list, pc, addr_size)
}

/// Decoded location for `pc` from a parsed list: the entry covering
/// `pc` wins, then the default location, then the first entry, so a
/// list naming no range covering `pc` still surfaces its location.
fn loclist_location(list: &LocList, pc: u64, addr_size: u8) -> Option<String> {
    decode_location_sized(&loclist_expr(list, pc, addr_size)?, addr_size)
}

/// Raw expression bytes of the location list entry covering `pc`, with
/// the same precedence as `loclist_location`: covering entry, then
/// default location, then first entry.
fn loclist_expr(list: &LocList, pc: u64, addr_size: u8) -> Option<Vec<u8>> {
    for e in &list.entries {
        if e.begin <= pc && pc < e.end {
            return Some(e.location.clone());
        }
    }
    if let Some(loc) = &list.default_location
        && decode_location_sized(loc, addr_size).is_some()
    {
        return Some(loc.clone());
    }
    list.entries.first().map(|e| e.location.clone())
}

fn loc_read_desc(r: &mut Reader) -> Result<Vec<u8>, String> {
    let n = r.uleb()? as usize;
    Ok(r.bytes(n)?.to_vec())
}

/// Parse one `.debug_loclists` list at `start`, bounded by `end`,
/// resolving `*_x` entries through `addr_tab`/`addr_base`
/// (unresolvable ones are consumed and skipped, and a missed
/// `base_addressx` leaves the base unchanged) and `offset_pair`
/// entries from `base_addr` (reset by base entries). Returns the
/// list (without its section offset) and the offset past the
/// terminating `DW_LLE_end_of_list`, or `None` on truncation, an
/// unknown kind, an inverted pair, or the entry cap.
fn loc_parse_one(
    section: &[u8],
    start: usize,
    end: usize,
    addr_size: u8,
    addr_tab: &[u8],
    addr_base: u64,
    base_addr: u64,
) -> Option<(LocList, usize)> {
    if !matches!(addr_size, 2 | 4 | 8) || start > end || end > section.len() {
        return None;
    }
    let mut r = Reader::at(section.get(..end)?, start);
    let mut base = base_addr;
    let mut list = LocList::default();
    loop {
        if r.pos >= end || list.entries.len() > RNG_MAX_ENTRIES {
            return None;
        }
        let kind = r.u8().ok()?;
        match kind {
            0x00 => return Some((list, r.pos)),
            0x01 => {
                // DW_LLE_base_addressx
                let idx = r.uleb().ok()?;
                if let Some(a) = rng_addrx(addr_tab, addr_base, idx, addr_size) {
                    base = a;
                }
            }
            0x02 | 0x03 | 0x04 => {
                // DW_LLE_startx_endx / startx_length / offset_pair:
                // two ULEB128 operands, then a counted location.
                let a = r.uleb().ok()?;
                let b = r.uleb().ok()?;
                let loc = loc_read_desc(&mut r).ok()?;
                let range = if kind == 0x02 {
                    match (
                        rng_addrx(addr_tab, addr_base, a, addr_size),
                        rng_addrx(addr_tab, addr_base, b, addr_size),
                    ) {
                        (Some(s), Some(e)) => Some((s, e)),
                        _ => None,
                    }
                } else if kind == 0x03 {
                    rng_addrx(addr_tab, addr_base, a, addr_size).map(|s| (s, s.saturating_add(b)))
                } else {
                    let s = base.saturating_add(a);
                    let e = base.saturating_add(b);
                    if e < s {
                        return None;
                    }
                    Some((s, e))
                };
                if let Some((s, e)) = range {
                    if e < s {
                        return None;
                    }
                    list.entries.push(LocEntry {
                        begin: s,
                        end: e,
                        location: loc,
                    });
                }
            }
            0x05 => {
                // DW_LLE_default_location
                list.default_location = Some(loc_read_desc(&mut r).ok()?);
            }
            0x06 => {
                // DW_LLE_base_address
                base = r.addr(addr_size).ok()?;
            }
            0x07 | 0x08 => {
                // DW_LLE_start_end / start_length, then a counted
                // location description.
                let s = r.addr(addr_size).ok()?;
                let e = if kind == 0x07 {
                    r.addr(addr_size).ok()?
                } else {
                    s.saturating_add(r.uleb().ok()?)
                };
                let loc = loc_read_desc(&mut r).ok()?;
                if e < s {
                    return None;
                }
                list.entries.push(LocEntry {
                    begin: s,
                    end: e,
                    location: loc,
                });
            }
            _ => return None,
        }
    }
}

/// Strict single-list parse used for DIE wiring: the whole section is
/// the bound, so a candidate offset must still terminate cleanly.
fn loclist_entries_at(
    section: &[u8],
    start: u64,
    addr_size: u8,
    addr_tab: &[u8],
    addr_base: u64,
    base_addr: u64,
) -> Option<LocList> {
    let start = usize::try_from(start).ok()?;
    loc_parse_one(
        section,
        start,
        section.len(),
        addr_size,
        addr_tab,
        addr_base,
        base_addr,
    )
    .map(|(mut list, _)| {
        list.offset = start as u64;
        list
    })
}

struct LocUnit {
    end: usize,
    addr_size: u8,
    offsets_table_pos: usize,
    offsets: Vec<u64>,
    lists_start: usize,
}

/// Parse one `.debug_loclists` contribution header at `pos`:
/// unit_length, version (5), address_size, segment_selector_size
/// (must be 0), offsets_count, then that many offset-size entries,
/// each relative to the start of the offsets table. The header's
/// address size wins; `addr_size_hint` (the CU's) is the fallback
/// when the header byte is not 2/4/8.
fn loc_parse_header(section: &[u8], pos: usize, addr_size_hint: u8) -> Option<LocUnit> {
    let mut r = Reader::at(section, pos);
    let first = r.u32().ok()?;
    let dwarf64 = first == 0xffff_ffff;
    let unit_len = if dwarf64 { r.u64().ok()? } else { first as u64 };
    let end = (r.pos as u64)
        .checked_add(unit_len)
        .and_then(|v| usize::try_from(v).ok())?;
    if end > section.len() {
        return None;
    }
    let version = r.u16().ok()?;
    let header_addr_size = r.u8().ok()?;
    let segment_size = r.u8().ok()?;
    if version != 5 || segment_size != 0 {
        return None;
    }
    let addr_size = match header_addr_size {
        2 | 4 | 8 => header_addr_size,
        _ => match addr_size_hint {
            2 | 4 | 8 => addr_size_hint,
            _ => return None,
        },
    };
    let offsets_count = r.u32().ok()? as usize;
    let word = if dwarf64 { 8usize } else { 4usize };
    let offsets_table_pos = r.pos;
    let lists_start = offsets_table_pos.checked_add(offsets_count.checked_mul(word)?)?;
    if lists_start > end {
        return None;
    }
    let mut offsets = Vec::with_capacity(offsets_count);
    for i in 0..offsets_count {
        offsets.push(rng_read_word(section, offsets_table_pos + i * word, word)?);
    }
    Some(LocUnit {
        end,
        addr_size,
        offsets_table_pos,
        offsets,
        lists_start,
    })
}

/// Parse a whole `.debug_loclists` section into its location lists,
/// sorted by section offset and deduplicated. Lists are found both
/// by the sequential scan from each contribution's first list (the
/// DW_FORM_sec_offset case, including an empty offsets table) and
/// through each contribution's offsets table (DW_FORM_loclistx).
///
/// No `.debug_addr` or CU base is available here, so `DW_LLE_*x`
/// entries are consumed and skipped and a missed `base_addressx`
/// leaves the base unchanged; `offset_pair` entries therefore use
/// base 0 unless a `base_address` entry precedes them in the same
/// list. Use [`parse_loclists_resolved`] for absolute results.
/// Malformed input yields the lists collected so far.
pub fn parse_loclists(section: &[u8], dwarf64: bool, addr_size: u8) -> Vec<LocList> {
    parse_loclists_resolved(section, dwarf64, addr_size, &[], 0, 0)
}

/// [`parse_loclists`] with `.debug_addr` resolution: `*_x` entries
/// resolve through `addr_tab[addr_base + index * addr_size]`, and
/// `offset_pair` entries start from `base_addr` (the CU's
/// DW_AT_low_pc). `dwarf64` is the caller's CU format; each unit's
/// initial-length marker is authoritative for its own header.
pub fn parse_loclists_resolved(
    section: &[u8],
    dwarf64: bool,
    addr_size: u8,
    addr_tab: &[u8],
    addr_base: u64,
    base_addr: u64,
) -> Vec<LocList> {
    let _ = dwarf64; // per-unit marker wins; see loc_parse_header
    let mut out: Vec<LocList> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let mut pos = 0usize;
    while pos < section.len() && out.len() < RNG_MAX_LISTS {
        let Some(unit) = loc_parse_header(section, pos, addr_size) else {
            break;
        };
        let mut lp = unit.lists_start;
        while lp < unit.end && out.len() < RNG_MAX_LISTS {
            match loc_parse_one(
                section,
                lp,
                unit.end,
                unit.addr_size,
                addr_tab,
                addr_base,
                base_addr,
            ) {
                Some((mut list, next)) if next > lp => {
                    if seen.insert(lp) {
                        list.offset = lp as u64;
                        out.push(list);
                    }
                    lp = next;
                }
                _ => break,
            }
        }
        for &rel in &unit.offsets {
            let start = match usize::try_from(rel)
                .ok()
                .and_then(|r| unit.offsets_table_pos.checked_add(r))
            {
                Some(s) => s,
                None => continue,
            };
            if start < unit.end && !seen.contains(&start) {
                if let Some((mut list, _)) = loc_parse_one(
                    section,
                    start,
                    unit.end,
                    unit.addr_size,
                    addr_tab,
                    addr_base,
                    base_addr,
                ) {
                    seen.insert(start);
                    list.offset = start as u64;
                    out.push(list);
                }
            }
        }
        if unit.end <= pos {
            break;
        }
        pos = unit.end;
    }
    out.sort_by_key(|l| l.offset);
    out
}

fn loc_parse_debug_loc_one(
    section: &[u8],
    start: usize,
    end: usize,
    addr_size: u8,
    base_addr: u64,
) -> Option<(Vec<LocEntry>, usize)> {
    if !matches!(addr_size, 2 | 4 | 8) || start > end || end > section.len() {
        return None;
    }
    let mut r = Reader::at(section.get(..end)?, start);
    let all_ones: u64 = match addr_size {
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    };
    let mut base = base_addr;
    let mut entries: Vec<LocEntry> = Vec::new();
    loop {
        let begin = r.addr(addr_size).ok()?;
        let ending = r.addr(addr_size).ok()?;
        if begin == 0 && ending == 0 {
            return Some((entries, r.pos));
        }
        if begin == all_ones {
            base = ending;
            continue;
        }
        let n = r.u16().ok()? as usize;
        let loc = r.bytes(n).ok()?.to_vec();
        if ending < begin {
            return None;
        }
        entries.push(LocEntry {
            begin: base.saturating_add(begin),
            end: base.saturating_add(ending),
            location: loc,
        });
        if entries.len() > RNG_MAX_ENTRIES {
            return None;
        }
    }
}

fn debug_loc_entries_at(
    section: &[u8],
    start: u64,
    addr_size: u8,
    base_addr: u64,
) -> Option<LocList> {
    let start = usize::try_from(start).ok()?;
    loc_parse_debug_loc_one(section, start, section.len(), addr_size, base_addr).map(
        |(entries, _)| LocList {
            offset: start as u64,
            entries,
            default_location: None,
        },
    )
}

/// Parse a whole `.debug_loc` section (DWARF4 and earlier) into its
/// lists in section order: entries are two address offsets, a u16
/// length and the location bytes, terminated by a (0, 0) pair and
/// taken as offsets from the applicable base (`base_addr`, normally
/// the CU's DW_AT_low_pc, reset by all-ones base-selection entries).
/// A malformed list ends the parse; lists collected so far survive.
pub fn parse_debug_loc(section: &[u8], addr_size: u8, base_addr: u64) -> Vec<LocList> {
    let mut out: Vec<LocList> = Vec::new();
    let mut pos = 0usize;
    while pos < section.len() && out.len() < RNG_MAX_LISTS {
        match loc_parse_debug_loc_one(section, pos, section.len(), addr_size, base_addr) {
            Some((entries, next)) if next > pos => {
                out.push(LocList {
                    offset: pos as u64,
                    entries,
                    default_location: None,
                });
                pos = next;
            }
            _ => break,
        }
    }
    out
}
