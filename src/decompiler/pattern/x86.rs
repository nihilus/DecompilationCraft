use crate::decompiler::jumptables::JumpTableInfo;
use crate::isa::x86_64::canonical_reg;
use crate::model::{Database, InstrKind, Instruction, PseudoLine};
use crate::symbols::dwarf::DwarfFrameInfo;
use std::collections::{HashMap, HashSet};

use super::dwarf_locals::{
    DwarfNames, VarLoc, dwarf_name_ok, parse_debug_locals, parse_slot_key, parse_var_location,
};
use super::parse::{
    arg_var_ident, expr_contains_value, is_reg_token, is_simple_ident, movsxz_src_width,
    normalize_mnemonic, operand_width_hint, parse_imm_token, parse_int_token, parse_mem, quote_c,
    reg_width, slot_frame, slot_key, slot_type, split_operands, strip_size_word,
};
use super::{Mem, Pending, owner_function, resolve_jump_tables};

const ARG_REGS: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const SETUP_REGS: [&str; 10] = [
    "rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11", "rax", "xmm0",
];

#[derive(Clone, Debug, Default)]
struct Slot {
    var: String,
    arg: Option<usize>,
    width: usize,
    is_array: bool,
    /// (base, disp) for the declaration comment.
    frame: Option<(String, i64)>,
}

/// PC just after the prologue (`endbr64`, callee-saved `push`,
/// `mov rbp,rsp`, `sub rsp,N`): the CFA rule there is the stable one
/// that `DW_AT_location` `fbreg` expressions are relative to.
fn prologue_end_pc(ins: &[Instruction]) -> u64 {
    let mut end = ins.first().map(|i| i.addr).unwrap_or(0);
    for i in ins {
        let m = i.mnemonic.trim_start_matches("rep ");
        let ops = split_operands(&i.operands);
        let advance = if m == "endbr64" {
            true
        } else if m == "push"
            && ops.len() == 1
            && matches!(
                canonical_reg(ops[0].trim()).as_str(),
                "rbp" | "rbx" | "r12" | "r13" | "r14" | "r15"
            )
        {
            true
        } else if m == "mov"
            && ops.len() == 2
            && canonical_reg(ops[0].trim()) == "rbp"
            && canonical_reg(ops[1].trim()) == "rsp"
        {
            true
        } else {
            m == "sub" && ops.len() == 2 && canonical_reg(ops[0].trim()) == "rsp"
        };
        if !advance {
            break;
        }
        end = i.addr.saturating_add(i.bytes.len() as u64);
    }
    end
}

pub(super) struct Lifter<'a> {
    name: String,
    ins: &'a [Instruction],
    addr_to_idx: HashMap<u64, usize>,
    labels: HashMap<u64, String>,
    /// How many jumps still need a label at each target instruction index.
    label_refs: HashMap<usize, usize>,
    slots: HashMap<String, Slot>,
    slot_order: Vec<String>,
    pub(super) reg_expr: HashMap<String, String>,
    /// Arg registers written since the last call; see `emit_call`.
    setup_regs: HashSet<String>,
    reg_vars: HashMap<String, String>,
    reg_var_width: HashMap<String, usize>,
    next_var: usize,
    observed_args: HashSet<usize>,
    /// Pre-lift normalization (see `normalize`): dominant frame base
    /// register ("rbp"/"rsp") and the prologue `sub rsp, N` size.
    frame_base: String,
    frame_size: i64,
    /// Per-arg-register ABI classification from the entry block:
    /// `arg_incoming[i]` is true when ARG_REGS[i] is read before it is
    /// written (or stored into its argument slot); same for xmm0..=7.
    arg_incoming: Vec<bool>,
    xmm_incoming: Vec<bool>,
    /// Entry registers follow the MSVC x64 order (rcx, rdx, r8, r9)
    /// rather than SysV (see `normalize`).
    msvc_like: bool,
    arg_pointer: HashSet<usize>,
    pub(super) pending: Option<Pending>,
    lines: Vec<PseudoLine>,
    /// Raw FP typing hints keyed by instruction address.
    pub(super) fp_hints: Vec<(u64, String)>,
    returns_value: bool,
    used_64bit_regs: bool,
    resolve_name: &'a dyn Fn(u64) -> Option<String>,
    resolve_string: &'a dyn Fn(u64) -> Option<String>,
    /// Validated jump tables by indirect-jump instruction index
    /// (empty when lifting segment-blind without a database).
    jump_tables: HashMap<usize, JumpTableInfo>,
    /// Exact DWARF frame facts for this function, when present.
    db: Option<&'a Database>,
    dwarf_frame: Option<DwarfFrameInfo>,
    /// Resolved frame base `(register, offset)` for `fbreg` operands.
    dwarf_frame_base: Option<(String, i64)>,
    /// Formal parameter names keyed by exact stack slot / canonical
    /// entry register; consulted only for argument slots.
    dwarf_param_slots: HashMap<String, String>,
    dwarf_param_regs: HashMap<String, String>,
    /// Struct field names (`base->field`) expanded from DWARF local
    /// types at exact, unique `DW_AT_data_member_location` offsets.
    dwarf_field_slots: HashMap<String, String>,
    /// DWARF-seeded variable names: pending fbreg offsets and exact
    /// breg slot keys, resolved slot keys, canonical DWARF register
    /// names, the resulting argument names, and the owner identity
    /// (`arg:N` / `slot:<key>` / `reg:<canon>`) each name was taken
    /// for, so one DWARF name cannot name two different variables.
    dwarf_fbreg: HashMap<i64, String>,
    dwarf_breg_slots: HashMap<String, String>,
    dwarf_slots: HashMap<String, String>,
    dwarf_regs: HashMap<String, String>,
    arg_names: HashMap<usize, String>,
    dwarf_owners: HashMap<String, String>,
    /// Instructions processed so far against the
    /// `max_instructions_per_function` option (0 = no budget);
    /// `lift_range` stops emitting once the budget is spent.
    steps: usize,
    max_steps: usize,
    /// Snapshot of `eliminate_unreachable_code` for this lift.
    eliminate_unreachable: bool,
}

impl<'a> Lifter<'a> {
    pub(super) fn new(
        name: &str,
        ins: &'a [Instruction],
        isa: &str,
        resolve_name: &'a dyn Fn(u64) -> Option<String>,
        resolve_string: &'a dyn Fn(u64) -> Option<String>,
        db: Option<&'a Database>,
    ) -> Self {
        let mut addr_to_idx = HashMap::new();
        for (i, ins) in ins.iter().enumerate() {
            addr_to_idx.insert(ins.addr, i);
        }
        // Jump tables first: their case/default targets need labels
        // even though no direct jump names them. `resolve_jump_table`
        // validates bounds, entry targets inside this function, and
        // table sanity, so vtable/call tables never qualify.
        let jump_tables: HashMap<usize, JumpTableInfo> = db
            .map(|db| resolve_jump_tables(db, name, ins))
            .unwrap_or_default();
        // Labels for every jump target inside the function, numbered in
        // address order like Hex-Rays.
        let mut targets: Vec<u64> = ins
            .iter()
            .filter_map(|i| i.target)
            .filter(|t| addr_to_idx.contains_key(t))
            .collect();
        for info in jump_tables.values() {
            for &(_, t) in &info.entries {
                if addr_to_idx.contains_key(&t) {
                    targets.push(t);
                }
            }
            if let Some(d) = info.default_target {
                if addr_to_idx.contains_key(&d) {
                    targets.push(d);
                }
            }
        }
        targets.sort_unstable();
        targets.dedup();
        let mut labels = HashMap::new();
        for (n, t) in targets.iter().enumerate() {
            labels.insert(*t, format!("LABEL_{}", n + 1));
        }
        let mut label_refs: HashMap<usize, usize> = HashMap::new();
        for ins in ins {
            if let Some(t) = ins.target {
                if let Some(&idx) = addr_to_idx.get(&t) {
                    *label_refs.entry(idx).or_default() += 1;
                }
            }
        }
        for info in jump_tables.values() {
            for &(_, t) in &info.entries {
                if let Some(&idx) = addr_to_idx.get(&t) {
                    *label_refs.entry(idx).or_default() += 1;
                }
            }
            if let Some(d) = info.default_target {
                if let Some(&idx) = addr_to_idx.get(&d) {
                    *label_refs.entry(idx).or_default() += 1;
                }
            }
        }
        let mut reg_expr = HashMap::new();
        for (n, r) in ARG_REGS.iter().enumerate() {
            reg_expr.insert(r.to_string(), format!("a{}", n + 1));
        }
        // Exact DWARF frame facts (formal params strictly separate
        // from locals), matched by function entry address. Legacy
        // `debug_locals` seeding is opt-in via `dwarf_locals_as_params`.
        let owner = db.and_then(|db| owner_function(db, name, ins));
        let prologue_end = prologue_end_pc(ins);
        let dwarf_frame = owner
            .zip(db)
            .and_then(|(f, db)| db.dwarf_frame.get(&f.addr).cloned());
        let dwarf_frame_base = dwarf_frame.as_ref().and_then(|frame| {
            crate::symbols::dwarf::resolve_frame_base(
                db?,
                frame.frame_base.as_deref(),
                prologue_end,
                if isa == "x86_64" { 8 } else { 4 },
            )
        });
        let dwarf = if crate::decompiler::options::current().dwarf_locals_as_params {
            owner
                .map(|f| parse_debug_locals(&f.debug_locals, isa))
                .unwrap_or_default()
        } else {
            DwarfNames::default()
        };
        let mut lifter = Self {
            name: name.to_string(),
            db,
            dwarf_frame,
            dwarf_frame_base,
            dwarf_param_slots: HashMap::new(),
            dwarf_param_regs: HashMap::new(),
            dwarf_field_slots: HashMap::new(),
            ins,
            addr_to_idx,
            labels,
            label_refs,
            slots: HashMap::new(),
            slot_order: Vec::new(),
            reg_expr,
            setup_regs: HashSet::new(),
            reg_vars: HashMap::new(),
            reg_var_width: HashMap::new(),
            next_var: 1,
            observed_args: HashSet::new(),
            frame_base: "rbp".to_string(),
            frame_size: 0,
            arg_incoming: vec![false; 6],
            xmm_incoming: vec![false; 8],
            msvc_like: false,
            arg_pointer: HashSet::new(),
            pending: None,
            lines: Vec::new(),
            fp_hints: Vec::new(),
            returns_value: false,
            used_64bit_regs: false,
            resolve_name,
            resolve_string,
            jump_tables,
            dwarf_fbreg: dwarf.fbreg,
            dwarf_breg_slots: dwarf.breg_slots,
            dwarf_slots: HashMap::new(),
            dwarf_regs: dwarf.regs,
            arg_names: HashMap::new(),
            dwarf_owners: HashMap::new(),
            steps: 0,
            max_steps: crate::decompiler::options::current().max_instructions_per_function,
            eliminate_unreachable: crate::decompiler::options::current().eliminate_unreachable_code,
        };
        lifter.prescan();
        lifter
    }

    /// Pre-lift normalization (RetDec-style preprocessing, no text
    /// rewriting): the frame base and size and the per-register ABI
    /// classification are computed from the entry block before any line
    /// is lifted, so slot names, argument names and the prototype do
    /// not depend on lift order.
    ///
    /// ABI classification: an argument register is *incoming* when the
    /// entry block reads it before writing it. SysV order is
    /// rdi/rsi/rdx/rcx/r8/r9 (+ xmm0..7 for the SSE class); the MSVC
    /// order rcx/rdx/r8/r9 is detected when rcx is incoming, rdi/rsi
    /// are not, and the prologue reserves shadow space (`sub rsp, >=0x20`).
    /// Incoming-ness gates `observed_args` in `reg_value` and feeds
    /// `prototype` directly: a register written before any read (the
    /// staging `mov rdx, [slot]` in `helper`) is no longer counted as
    /// an argument of this function. Classification cannot fix
    /// rendered call arguments (callee arity is unknown here), so the
    /// call-site half of the same defect class stays with the
    /// staging-transfer clearing in `emit_mov`; the two together make
    /// `helper(a1, a2)` and a two-argument prototype out of the same
    /// instruction stream that used to render `(a1, a2, a2)` / `a3`.
    fn normalize(&mut self) {
        // Frame base: majority vote over stack-slot operands.
        let (mut rbp_votes, mut rsp_votes) = (0usize, 0usize);
        for ins in self.ins {
            for op in split_operands(&ins.operands) {
                if let Some((base, _)) = slot_frame(&op) {
                    if base == "rbp" {
                        rbp_votes += 1;
                    } else if base == "rsp" {
                        rsp_votes += 1;
                    }
                }
            }
        }
        if rsp_votes > rbp_votes {
            self.frame_base = "rsp".to_string();
        }
        // Entry-block scan until the first call or return.
        let mut end = self.ins.len();
        for (i, ins) in self.ins.iter().enumerate() {
            if ins.mnemonic == "call" || ins.mnemonic == "ret" {
                end = i;
                break;
            }
        }
        let (mut gp_in, mut gp_written) = (vec![false; 6], vec![false; 6]);
        let (mut xmm_in, mut xmm_written) = (vec![false; 8], vec![false; 8]);
        for ins in &self.ins[..end] {
            let ops = split_operands(&ins.operands);
            let m = normalize_mnemonic(ins.mnemonic.trim_start_matches("rep ").trim());
            if m == "sub" && ops.first().is_some_and(|o| o.trim() == "rsp") && self.frame_size == 0
            {
                if let Some(n) = ops.get(1).and_then(|o| parse_int_token(o)) {
                    self.frame_size = n;
                }
            }
            let pure_write = matches!(
                m.as_str(),
                "mov" | "movzx" | "movsx" | "movsxd" | "movabs" | "lea" | "pop"
            );
            let read_write = matches!(
                m.as_str(),
                "add"
                    | "sub"
                    | "and"
                    | "or"
                    | "xor"
                    | "adc"
                    | "sbb"
                    | "imul"
                    | "mul"
                    | "div"
                    | "idiv"
                    | "shl"
                    | "shr"
                    | "sal"
                    | "sar"
                    | "rol"
                    | "ror"
                    | "rcl"
                    | "rcr"
                    | "inc"
                    | "dec"
                    | "neg"
                    | "not"
                    | "xchg"
                    | "cmpxchg"
            );
            for (j, op) in ops.iter().enumerate() {
                for tok in op.split(|c: char| !c.is_ascii_alphanumeric()) {
                    if tok.is_empty() {
                        continue;
                    }
                    let canon = canonical_reg(tok);
                    if let Some(idx) = ARG_REGS.iter().position(|r| *r == canon) {
                        if j == 0 && pure_write {
                            gp_written[idx] = true;
                        } else {
                            if !gp_written[idx] {
                                gp_in[idx] = true;
                            }
                            if j == 0 && read_write {
                                gp_written[idx] = true;
                            }
                        }
                    } else if let Some(xn) = tok
                        .strip_prefix("xmm")
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|n| *n < 8)
                    {
                        if j == 0 && pure_write {
                            xmm_written[xn] = true;
                        } else {
                            if !xmm_written[xn] {
                                xmm_in[xn] = true;
                            }
                            if j == 0 && read_write {
                                xmm_written[xn] = true;
                            }
                        }
                    }
                }
            }
        }
        self.arg_incoming = gp_in;
        self.xmm_incoming = xmm_in;
        // ARG_REGS indices: rdi=0, rsi=1, rdx=2, rcx=3.
        self.msvc_like = self.arg_incoming[3]
            && !self.arg_incoming[0]
            && !self.arg_incoming[1]
            && self.frame_size >= 0x20;
        if self.msvc_like {
            for (n, r) in ["rcx", "rdx", "r8", "r9"].iter().enumerate() {
                self.reg_expr.insert(r.to_string(), format!("a{}", n + 1));
            }
            self.reg_expr.remove("rdi");
            self.reg_expr.remove("rsi");
        }
    }

    fn arg_index_for_reg(&self, reg: &str) -> Option<usize> {
        if self.msvc_like {
            return ["rcx", "rdx", "r8", "r9"].iter().position(|r| *r == reg);
        }
        ARG_REGS.iter().position(|r| *r == reg)
    }

    fn prescan(&mut self) {
        self.normalize();
        let isa = self.db.map(|d| d.isa.as_str()).unwrap_or("x86_64");
        // Exact DWARF frame facts: formal parameters are held apart
        // from locals, and `fbreg` is resolved through the real
        // `DW_AT_frame_base` (CFA + FDE offset for GCC) rather than
        // assuming the frame base is rbp.
        let frame_base = self.dwarf_frame_base.clone();
        if let Some(frame) = self.dwarf_frame.clone() {
            for (name, loc) in &frame.params {
                if !dwarf_name_ok(name) {
                    continue;
                }
                match parse_var_location(loc, isa, frame_base.as_ref()) {
                    Some(VarLoc::Slot(key)) => {
                        self.dwarf_param_slots
                            .entry(key)
                            .or_insert_with(|| name.clone());
                    }
                    Some(VarLoc::Reg(reg)) => {
                        self.dwarf_param_regs
                            .entry(reg)
                            .or_insert_with(|| name.clone());
                    }
                    None => {}
                }
            }
            for (name, loc) in &frame.locals {
                if !dwarf_name_ok(name) {
                    continue;
                }
                match parse_var_location(loc, isa, frame_base.as_ref()) {
                    Some(VarLoc::Slot(key)) => {
                        self.dwarf_slots.entry(key).or_insert_with(|| name.clone());
                    }
                    Some(VarLoc::Reg(reg)) => {
                        self.dwarf_regs.entry(reg).or_insert_with(|| name.clone());
                    }
                    None => {}
                }
            }
            self.seed_struct_fields(&frame, frame_base.as_ref());
        }
        // Legacy `debug_locals` hints: exact slot/register matches
        // only — a name with no location, or a location this lifter
        // cannot model, keeps the generated name.
        {
            let breg: Vec<(String, String)> = self
                .dwarf_breg_slots
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (key, name) in breg {
                self.dwarf_slots.entry(key).or_insert(name);
            }
            let fbreg: Vec<(i64, String)> = self
                .dwarf_fbreg
                .iter()
                .map(|(d, v)| (*d, v.clone()))
                .collect();
            for (disp, name) in fbreg {
                let (reg, off) = frame_base
                    .clone()
                    .unwrap_or_else(|| (self.frame_base.clone(), 0));
                let key = format!("{reg}{:+}", off + disp);
                self.dwarf_slots.entry(key).or_insert(name);
            }
            // A register-located DWARF variable seeds its argument
            // register's symbolic value, so direct reads and the
            // slot spilled from that register share the name.
            let regs: Vec<(String, String)> = self
                .dwarf_regs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let param_regs: Vec<(String, String)> = self
                .dwarf_param_regs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (reg, name) in regs.into_iter().chain(param_regs) {
                if let Some(arg) = self.arg_index_for_reg(&reg) {
                    let owner = format!("arg:{arg}");
                    if self.dwarf_take(&name, &owner) {
                        self.reg_expr.insert(reg, name.clone());
                        self.arg_names.insert(arg, name);
                    }
                }
            }
        }
        // Pass 1: stack slots written from an argument register before any
        // call become that argument (mov [rbp-0x48], rdi  =>  a1).
        let first_call = self
            .ins
            .iter()
            .position(|i| i.mnemonic == "call")
            .unwrap_or(self.ins.len());
        for ins in &self.ins[..first_call] {
            if ins.mnemonic != "mov" {
                continue;
            }
            let ops = split_operands(&ins.operands);
            if ops.len() == 2 {
                if let Some(key) = slot_key(&ops[0]) {
                    let src = canonical_reg(ops[1].trim());
                    if let Some(arg) = ARG_REGS.iter().position(|r| *r == src) {
                        if !self.slots.contains_key(&key) {
                            let (base, disp) = slot_frame(&ops[0]).unwrap_or_default();
                            let owner = format!("arg:{arg}");
                            let mut var = None;
                            if let Some(nm) = self.dwarf_param_slots.get(&key).cloned() {
                                if self.dwarf_take(&nm, &owner) {
                                    var = Some(nm);
                                }
                            }
                            if var.is_none() && self.dwarf_frame.is_none() {
                                var = self.dwarf_slot_name(&key, &owner);
                            }
                            if var.is_none() {
                                if let Some(nm) = self.arg_names.get(&arg).cloned() {
                                    if self.dwarf_take(&nm, &owner) {
                                        var = Some(nm);
                                    }
                                }
                            }
                            let var = match var {
                                Some(nm) => {
                                    self.reg_expr.insert(ARG_REGS[arg].to_string(), nm.clone());
                                    self.arg_names.insert(arg, nm.clone());
                                    nm
                                }
                                None => format!("a{}", arg + 1),
                            };
                            self.slots.insert(
                                key.clone(),
                                Slot {
                                    var,
                                    arg: Some(arg),
                                    width: reg_width(&ops[1]),
                                    is_array: false,
                                    frame: Some((base, disp)),
                                },
                            );
                            self.slot_order.push(key);
                            self.observed_args.insert(arg);
                        }
                    }
                }
            }
        }
        // A register stored into its argument slot is incoming even
        // when the entry scan saw no direct read of it.
        for slot in self.slots.values() {
            if let Some(arg) = slot.arg {
                if arg < self.arg_incoming.len() {
                    self.arg_incoming[arg] = true;
                }
            }
        }
        // Exact DWARF formal parameters bound the register-argument
        // count: a read of rcx/cl (e.g. a decoded shift count) past the
        // last declared parameter is not an argument of this function.
        if let Some(frame) = &self.dwarf_frame {
            let nparams = frame.params.len().min(6);
            if nparams > 0 {
                for arg in nparams..self.arg_incoming.len() {
                    self.arg_incoming[arg] = false;
                    self.observed_args.remove(&arg);
                    self.reg_expr.remove(ARG_REGS[arg]);
                }
            }
        }
        // Pass 2: every other stack slot, in first-seen order.
        for ins in self.ins {
            for op in split_operands(&ins.operands) {
                if let Some(key) = slot_key(&op) {
                    if !self.slots.contains_key(&key) {
                        let (base, disp) = slot_frame(&op).unwrap_or_default();
                        let owner = format!("slot:{key}");
                        let var = match self.dwarf_slot_name(&key, &owner) {
                            Some(nm) => nm,
                            None => self.alloc_var(),
                        };
                        self.slots.insert(
                            key.clone(),
                            Slot {
                                var,
                                arg: None,
                                width: 0,
                                is_array: false,
                                frame: Some((base, disp)),
                            },
                        );
                        self.slot_order.push(key);
                    }
                }
                // lea reg, [rbp-x]  =>  the slot decays to an array.
                if ins.mnemonic == "lea" {
                    if let Some(key) = slot_key(&op) {
                        if let Some(slot) = self.slots.get_mut(&key) {
                            slot.is_array = true;
                        }
                    }
                }
                // Argument register used as a memory base => pointer arg.
                if let Some(mem) = parse_mem(&op) {
                    if let Some(base) = &mem.base {
                        let canon = canonical_reg(base);
                        if let Some(arg) = ARG_REGS.iter().position(|r| *r == canon) {
                            self.arg_pointer.insert(arg);
                        }
                    }
                }
                // Width hints from byte accesses.
                let width = operand_width_hint(ins, &op);
                if width > 0 {
                    if let Some(key) = slot_key(&op) {
                        if let Some(slot) = self.slots.get_mut(&key) {
                            if slot.width == 0 {
                                slot.width = width;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Expand aggregate-typed DWARF locals into exact-offset field
    /// names (`origin_point->x_coord`) from `db.local_types` and
    /// `DW_AT_data_member_location`. Only a unique field at an exact
    /// offset qualifies, so union-shared offsets stay generic.
    fn seed_struct_fields(&mut self, frame: &DwarfFrameInfo, fb: Option<&(String, i64)>) {
        let Some(db) = self.db else {
            return;
        };
        let isa = db.isa.as_str();
        let mut bases = Vec::new();
        for (name, loc) in frame.locals.iter().chain(frame.params.iter()) {
            if !dwarf_name_ok(name) {
                continue;
            }
            let Some(VarLoc::Slot(key)) = parse_var_location(loc, isa, fb) else {
                continue;
            };
            if let Some((reg, disp)) = parse_slot_key(&key) {
                if reg == "rbp" || reg == "rsp" {
                    bases.push((name.clone(), reg, disp));
                }
            }
        }
        for (name, base_reg, base_disp) in bases {
            let Some(ty) = frame
                .var_types
                .iter()
                .find(|(n, _)| n == &name)
                .map(|(_, t)| t.as_str())
            else {
                continue;
            };
            if ty.contains('*') || ty.contains('&') || ty.contains('[') {
                continue;
            }
            let Some(lt_idx) = crate::decompiler::hdr_match_local_type(db, ty) else {
                continue;
            };
            let lt = &db.local_types[lt_idx];
            if lt.fields.is_empty() || lt.size == 0 {
                continue;
            }
            for (_, fname, foff) in &lt.fields {
                if !dwarf_name_ok(fname) || lt.fields.iter().filter(|f| f.2 == *foff).count() != 1 {
                    continue;
                }
                let key = format!("{}{:+}", base_reg, base_disp.saturating_add(*foff as i64));
                let field_name = format!("{name}->{fname}");
                self.dwarf_field_slots.entry(key).or_insert(field_name);
            }
        }
        for (key, name) in &self.dwarf_field_slots {
            // A struct's field at offset 0 shares the base slot: the
            // exact field name wins for that slot.
            self.dwarf_slots.insert(key.clone(), name.clone());
        }
    }

    fn alloc_var(&mut self) -> String {
        let v = format!("v{}", self.next_var);
        self.next_var += 1;
        v
    }

    /// Claim a DWARF name for one variable identity (`arg:N` /
    /// `slot:<key>` / `reg:<canon>`). The same identity may claim it
    /// again (an argument register and its spill slot are one
    /// variable); a different identity may not, so shadowed scopes
    /// reusing a name keep the generated name for the later one.
    fn dwarf_take(&mut self, name: &str, owner: &str) -> bool {
        match self.dwarf_owners.get(name) {
            Some(o) if o != owner => false,
            _ => {
                self.dwarf_owners
                    .insert(name.to_string(), owner.to_string());
                true
            }
        }
    }

    fn dwarf_slot_name(&mut self, key: &str, owner: &str) -> Option<String> {
        let name = self.dwarf_slots.get(key)?.clone();
        if self.dwarf_take(&name, owner) {
            Some(name)
        } else {
            None
        }
    }

    fn is_var_name(&self, s: &str) -> bool {
        self.slots.values().any(|slot| slot.var == s)
            || self.reg_vars.values().any(|v| v == s)
            || self.arg_names.values().any(|v| v == s)
    }

    pub(super) fn slot_var(&mut self, key: &str) -> String {
        if let Some(slot) = self.slots.get(key) {
            return slot.var.clone();
        }
        let owner = format!("slot:{key}");
        let var = match self.dwarf_slot_name(key, &owner) {
            Some(nm) => nm,
            None => self.alloc_var(),
        };
        self.slots.insert(
            key.to_string(),
            Slot {
                var: var.clone(),
                arg: None,
                width: 0,
                is_array: false,
                frame: None,
            },
        );
        self.slot_order.push(key.to_string());
        var
    }

    fn slot_is_array(&self, key: &str) -> bool {
        self.slots
            .get(key)
            .is_some_and(|s| s.is_array && s.arg.is_none())
    }

    pub(super) fn reg_var(&mut self, canon: &str, width: usize) -> String {
        if let Some(v) = self.reg_vars.get(canon) {
            return v.clone();
        }
        let owner = format!("reg:{canon}");
        let v = match self.dwarf_regs.get(canon).cloned() {
            Some(nm) if self.dwarf_take(&nm, &owner) => nm,
            _ => self.alloc_var(),
        };
        self.reg_vars.insert(canon.to_string(), v.clone());
        if width > 0 {
            self.reg_var_width.insert(canon.to_string(), width);
        }
        v
    }

    /// Expression for a register's current symbolic value.
    fn reg_value(&mut self, canon: &str) -> String {
        if ARG_REGS.contains(&canon) {
            if let Some(arg) = ARG_REGS.iter().position(|r| *r == canon) {
                // Only registers classified incoming before lifting count
                // as arguments here; a staged temporary read (mov rsi, rdx
                // after writing rdx) must not invent an a3.
                if self.arg_incoming.get(arg).copied().unwrap_or(true) {
                    self.observed_args.insert(arg);
                }
            }
        }
        if let Some(expr) = self.reg_expr.get(canon) {
            return expr.clone();
        }
        if canon == "rsp" || canon == "rbp" || canon == "rip" {
            return canon.to_string();
        }
        let v = self.reg_var(canon, 0);
        self.reg_expr.insert(canon.to_string(), v.clone());
        v
    }

    pub(super) fn expr(&mut self, operand: &str, ins: &Instruction, address: bool) -> String {
        let op = strip_size_word(operand.trim());
        if let Some(mem) = parse_mem(op) {
            return self.mem_expr(&mem, ins, address, op);
        }
        if is_reg_token(op) {
            let canon = canonical_reg(op);
            if op.len() == 3 && op.ends_with('q') {
                self.used_64bit_regs = true;
            }
            if [
                "rax", "rcx", "rdx", "rbx", "rsi", "rdi", "r8", "r9", "r10", "r11",
            ]
            .contains(&canon.as_str())
                && !op.chars().any(|c| c.is_ascii_digit() && canon == op)
            {
                // A full 64-bit spelling marks 64-bit usage for the prototype.
                if op == canon {
                    self.used_64bit_regs = true;
                }
            }
            return self.reg_value(&canon);
        }
        op.to_string()
    }

    /// Value for an operand that is a register or a memory reference;
    /// immediates stay literal (unlike `expr`, which would resolve a
    /// bare number as an absolute address).
    fn expr_or_raw(&mut self, operand: &str, ins: &Instruction) -> String {
        let op = operand.trim();
        if is_reg_token(op) || op.contains('[') {
            self.expr(op, ins, false)
        } else {
            op.to_string()
        }
    }

    fn mem_expr(&mut self, mem: &Mem, ins: &Instruction, address: bool, raw: &str) -> String {
        if mem.base.as_deref() == Some("rip") {
            if let Some(target) = ins.rip_target {
                if let Some(s) = (self.resolve_string)(target) {
                    return quote_c(&s);
                }
                if let Some(name) = (self.resolve_name)(target) {
                    return if address { format!("&{name}") } else { name };
                }
                let unk = format!("unk_{target:X}");
                return if address { format!("&{unk}") } else { unk };
            }
            return raw.to_string();
        }
        // Stack slot: [rbp+d] / [rsp+d] with no index.
        if mem.index.is_none() {
            if let Some(base) = &mem.base {
                let canon = canonical_reg(base);
                if canon == "rbp" || canon == "rsp" {
                    let key = format!("{canon}{:+}", mem.disp);
                    let var = self.slot_var(&key);
                    if address {
                        if self.slot_is_array(&key) {
                            return var;
                        }
                        return format!("&{var}");
                    }
                    return var;
                }
            }
        }
        // Absolute [0x...] with no base/index.
        if mem.base.is_none() && mem.index.is_none() {
            let target = mem.disp as u64;
            if let Some(s) = (self.resolve_string)(target) {
                return quote_c(&s);
            }
            if let Some(name) = (self.resolve_name)(target) {
                return if address { format!("&{name}") } else { name };
            }
            let unk = format!("unk_{target:X}");
            return if address { format!("&{unk}") } else { unk };
        }
        let base_expr = match &mem.base {
            Some(b) => self.reg_value(&canonical_reg(b)),
            None => String::new(),
        };
        let mut inner = base_expr.clone();
        if let Some(idx) = &mem.index {
            let idx_expr = self.reg_value(&canonical_reg(idx));
            if inner.is_empty() {
                inner = idx_expr.clone();
            } else {
                inner.push_str(" + ");
                inner.push_str(&idx_expr);
            }
            if mem.scale != 1 {
                inner.push_str(&format!(" * {}", mem.scale));
            }
        }
        if mem.disp != 0 {
            if inner.is_empty() {
                inner = format!("{}", mem.disp);
            } else if mem.disp > 0 {
                inner.push_str(&format!(" + {}", mem.disp));
            } else {
                inner.push_str(&format!(" - {}", -mem.disp));
            }
        }
        // Hex-Rays struct fields: a1->field_8 for a small positive
        // displacement off a known argument/local pointer (stack slots
        // returned above; rip/global bases excluded by the ident test).
        if mem.index.is_none() && mem.disp > 0 && mem.disp <= 0x100 {
            let core = arg_var_ident(&base_expr)
                .or_else(|| self.is_var_name(&base_expr).then_some(base_expr.as_str()));
            if let Some(core) = core {
                return if address {
                    format!("&{core}->field_{}", mem.disp)
                } else {
                    format!("{core}->field_{}", mem.disp)
                };
            }
        }
        if address {
            return inner;
        }
        // Value context: a1[d] for plain positive displacements off a
        // simple base, *p for 0, *(p + i) for indexed forms.
        if mem.index.is_none()
            && mem.disp > 0
            && !base_expr.is_empty()
            && is_simple_ident(&base_expr)
        {
            return format!("{base_expr}[{}]", mem.disp);
        }
        if mem.index.is_none() && mem.disp == 0 && !base_expr.is_empty() {
            return format!("*{base_expr}");
        }
        format!("*({inner})")
    }

    fn label_for(&self, target: u64) -> String {
        self.labels
            .get(&target)
            .cloned()
            .unwrap_or_else(|| format!("LABEL_{target:X}"))
    }

    /// Condition text for a taken conditional jump (`jump_taken`), or its
    /// negation when `negated` is set (fall-through block).
    fn condition(&self, cc: &str, negated: bool) -> String {
        let Some(p) = &self.pending else {
            return "1".to_string();
        };
        if p.nonzero {
            let taken = match cc {
                "jz" | "je" => format!("{} == 0", p.left),
                "jnz" | "jne" => p.left.clone(),
                "js" => format!("{} < 0", p.left),
                "jns" => format!("{} >= 0", p.left),
                _ => p.left.clone(),
            };
            if !negated {
                return taken;
            }
            return match cc {
                "jz" | "je" => p.left.clone(),
                "js" => format!("{} >= 0", p.left),
                "jns" => format!("{} < 0", p.left),
                _ => format!("{} == 0", p.left),
            };
        }
        let right = p.right.clone().unwrap_or_default();
        let rel = |c: &str| -> &'static str {
            match c {
                "je" | "jz" => "==",
                "jne" | "jnz" => "!=",
                "jb" | "jl" => "<",
                "ja" | "jg" | "jnbe" | "jnle" => ">",
                "jnb" | "jnl" | "jae" | "jge" => ">=",
                "jbe" | "jle" => "<=",
                _ => ">",
            }
        };
        let negate = |r: &str| -> &'static str {
            match r {
                "==" => "!=",
                "!=" => "==",
                "<" => ">=",
                ">=" => "<",
                "<=" => ">",
                _ => "<=",
            }
        };
        let r = rel(cc);
        let r = if negated { negate(r) } else { r };
        format!("{} {} {}", p.left, r, right)
    }

    pub(super) fn run(&mut self) -> Vec<PseudoLine> {
        let mut body: Vec<PseudoLine> = Vec::new();
        self.lift_range(0, self.ins.len(), 1, &mut body);
        let mut out: Vec<PseudoLine> = Vec::new();
        out.push(PseudoLine::new(0, self.prototype(), None));
        out.push(PseudoLine::new(0, "{", None));
        for decl in self.declarations() {
            out.push(PseudoLine::new(1, decl, None));
        }
        if !self.declarations().is_empty() && !body.is_empty() {
            out.push(PseudoLine::new(0, "", None));
        }
        out.extend(body);
        out.push(PseudoLine::new(0, "}", None));
        out
    }

    fn lift_range(&mut self, start: usize, end: usize, indent: u8, out: &mut Vec<PseudoLine>) {
        let mut i = start;
        // After a `return`/`goto` line nothing up to the next jump target
        // can be reached by fall-through: skip it (`labels` keys are the
        // internal jump targets computed in `new`). Local to this range,
        // so a structured-if target past the block stays live.
        let mut dead = false;
        while i < end {
            self.steps += 1;
            if self.max_steps > 0 && self.steps > self.max_steps {
                break;
            }
            if dead && self.eliminate_unreachable {
                if self.labels.contains_key(&self.ins[i].addr) {
                    dead = false;
                } else {
                    i += 1;
                    continue;
                }
            }
            // Label line when an as-yet-unconsumed jump targets here.
            if self.label_refs.get(&i).copied().unwrap_or(0) > 0 {
                if let Some(label) = self.labels.get(&self.ins[i].addr).cloned() {
                    out.push(PseudoLine::new(
                        indent.saturating_sub(1).max(1),
                        format!("{label}:"),
                        Some(self.ins[i].addr),
                    ));
                }
            }
            let ins = self.ins[i].clone();
            match ins.kind {
                InstrKind::CondJump => {
                    let taken = self.condition(&ins.mnemonic, false);
                    if let (Some(t), Some(&tidx)) = (
                        ins.target,
                        ins.target.and_then(|a| self.addr_to_idx.get(&a)),
                    ) {
                        if tidx > i
                            && tidx <= end
                            && tidx - i - 1 <= 48
                            && self.block_clean(i + 1, tidx)
                            && !self.is_jump_table_default(i, t)
                        {
                            // Structured if: fall-through block runs when the
                            // jump condition is false.
                            let neg = self.condition(&ins.mnemonic, true);
                            let opens = taken.len() > 0;
                            let _ = opens;
                            out.push(PseudoLine::new(
                                indent,
                                format!("if ( {neg} )"),
                                Some(ins.addr),
                            ));
                            self.pending = None;
                            // Consume one label reference to the target: the
                            // structured jump no longer needs the label.
                            if let Some(c) = self.label_refs.get_mut(&tidx) {
                                *c = c.saturating_sub(1);
                            }
                            out.push(PseudoLine::new(indent, "{", Some(ins.addr)));
                            self.lift_range(i + 1, tidx, indent + 1, out);
                            out.push(PseudoLine::new(indent, "}", Some(ins.addr)));
                            i = tidx;
                            continue;
                        }
                        if tidx > i {
                            let _ = t;
                        }
                    }
                    if let Some(t) = ins.target {
                        let label = self.label_for(t);
                        let backward = self.addr_to_idx.get(&t).is_some_and(|&ti| ti < i);
                        let _ = backward;
                        out.push(PseudoLine::new(
                            indent,
                            format!("if ( {taken} ) goto {label};"),
                            Some(ins.addr),
                        ));
                    }
                    self.pending = None;
                    i += 1;
                }
                InstrKind::Jump => {
                    if let Some(info) = self.jump_tables.get(&i).cloned() {
                        let scrutinee = self.jump_table_scrutinee(i, &info);
                        out.push(PseudoLine::new(
                            indent,
                            format!("switch ({scrutinee}) {{"),
                            Some(ins.addr),
                        ));
                        for (value, target) in &info.entries {
                            if let Some(label) = self.labels.get(target) {
                                out.push(PseudoLine::new(
                                    indent + 1,
                                    format!("case {value}: goto {label};"),
                                    Some(ins.addr),
                                ));
                            }
                        }
                        if let Some(d) = info.default_target {
                            if let Some(label) = self.labels.get(&d).cloned() {
                                out.push(PseudoLine::new(
                                    indent + 1,
                                    format!("default: goto {label};"),
                                    Some(ins.addr),
                                ));
                            }
                        }
                        out.push(PseudoLine::new(indent, "}".to_string(), Some(ins.addr)));
                        self.pending = None;
                        dead = true;
                        i += 1;
                        continue;
                    }
                    // A jump to the next instruction emitted no line and
                    // falls through; any other jmp (or an indirect one)
                    // leaves the following instructions dead until a target.
                    let mut emitted_goto = ins.target.is_none();
                    if let Some(t) = ins.target {
                        if self.addr_to_idx.get(&t).copied() != Some(i + 1) {
                            let label = self.label_for(t);
                            out.push(PseudoLine::new(
                                indent,
                                format!("goto {label};"),
                                Some(ins.addr),
                            ));
                            emitted_goto = true;
                        }
                    }
                    self.pending = None;
                    dead = emitted_goto;
                    i += 1;
                }
                InstrKind::Call => {
                    self.emit_call(&ins, indent, out);
                    i += 1;
                }
                InstrKind::Ret => {
                    self.emit_return(&ins, indent, out);
                    dead = true;
                    i += 1;
                }
                InstrKind::Nop => {
                    i += 1;
                }
                InstrKind::Normal => {
                    self.emit_normal(&ins, indent, out);
                    i += 1;
                }
            }
        }
    }

    /// A block can become a structured `if` body when nothing inside jumps
    /// out of it (other than to its end) or back before it.
    fn block_clean(&self, start: usize, end: usize) -> bool {
        for ins in &self.ins[start..end] {
            if let Some(t) = ins.target {
                if let Some(&ti) = self.addr_to_idx.get(&t) {
                    if ti < start || (ti >= start && ti < end) {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Whether this conditional jump is the bounds-check default
    /// branch of a resolved jump table ahead of it: keep it a plain
    /// `goto` so the default block keeps its label.
    fn is_jump_table_default(&self, idx: usize, target: u64) -> bool {
        self.jump_tables
            .iter()
            .any(|(&jmp_idx, info)| jmp_idx > idx && info.default_target == Some(target))
    }

    /// Scrutinee text for a resolved jump table: the index the
    /// bounds-check `cmp` tested, as valued at that `cmp` (see
    /// `clean_index_expr`). Falls back to the register the nearest
    /// preceding `cmp` bounded, as currently lifted, when no clean
    /// index expression is identified — the register then holds
    /// the table-load target address computed after the check.
    fn jump_table_scrutinee(&self, jmp_idx: usize, info: &JumpTableInfo) -> String {
        if let Some(expr) = self.clean_index_expr(jmp_idx, info) {
            return expr;
        }
        let start = jmp_idx.saturating_sub(32);
        for ins in self.ins[start..jmp_idx].iter().rev() {
            if normalize_mnemonic(&ins.mnemonic) != "cmp" {
                continue;
            }
            let ops = split_operands(&ins.operands);
            let Some(reg) = ops.first() else { continue };
            let canon = canonical_reg(reg.trim());
            if let Some(expr) = self.reg_expr.get(&canon) {
                return expr.clone();
            }
            if let Some(pos) = ARG_REGS.iter().position(|r| *r == canon) {
                return format!("a{}", pos + 1);
            }
            return canon;
        }
        "rax".to_string()
    }

    /// Pre-load index expression for a resolved jump table: the
    /// base register at the search-window start after walking the
    /// bounds-`cmp` register's definition chain back through
    /// copies and immediate adjustments. Case values are already
    /// folded with the bounds idiom's `min` (the `(idx - min)`
    /// adjustment), so the pre-adjustment register is the
    /// scrutinee. `None` — a memory-operand `cmp`, a definition
    /// the walk cannot resolve (load, register arithmetic, block
    /// terminator, call clobber), or no guarding `cmp` — keeps
    /// the caller's previous rendering.
    fn clean_index_expr(&self, jmp_idx: usize, info: &JumpTableInfo) -> Option<String> {
        // Does the instruction at `idx` write canonical register
        // `canon` in its first operand (or implicitly, for the
        // one-operand mul/div family)?
        let writes = |idx: usize, canon: &str| -> bool {
            let ins = &self.ins[idx];
            let m = normalize_mnemonic(&ins.mnemonic);
            let ops = split_operands(&ins.operands);
            if matches!(m.as_str(), "mul" | "imul" | "div" | "idiv") && ops.len() == 1 {
                return canon == "rax" || canon == "rdx";
            }
            const WRITE_OPS: [&str; 31] = [
                "mov", "movzx", "movsx", "movsxd", "movabs", "lea", "add", "sub", "adc", "sbb",
                "and", "or", "xor", "imul", "mul", "div", "idiv", "shl", "shr", "sal", "sar",
                "rol", "ror", "rcl", "rcr", "inc", "dec", "neg", "not", "pop", "xchg",
            ];
            if !WRITE_OPS.contains(&m.as_str()) {
                return false;
            }
            match ops.first() {
                Some(dst) => is_reg_token(dst.trim()) && canonical_reg(dst.trim()) == canon,
                None => false,
            }
        };
        let start = jmp_idx.saturating_sub(32);
        // The bounds `cmp`: nearest preceding `cmp` on a register
        // whose conditional jump goes to this table's default.
        let mut cmp_idx = None;
        let mut want = String::new();
        for idx in (start..jmp_idx).rev() {
            let ins = &self.ins[idx];
            if normalize_mnemonic(&ins.mnemonic) != "cmp" {
                continue;
            }
            let ops = split_operands(&ins.operands);
            let Some(reg) = ops.first() else { continue };
            let reg = reg.trim();
            if !is_reg_token(reg) {
                return None;
            }
            if let Some(def) = info.default_target {
                // Mnemonic-checked as well as kind-checked: some
                // condition codes (`ja`/`jg`) classify as `Normal`.
                let guards = self.ins.get(idx + 1).is_some_and(|jcc| {
                    jcc.target == Some(def)
                        && (matches!(jcc.kind, InstrKind::CondJump)
                            || (normalize_mnemonic(&jcc.mnemonic).starts_with('j')
                                && normalize_mnemonic(&jcc.mnemonic) != "jmp"))
                });
                if !guards {
                    continue;
                }
            }
            cmp_idx = Some(idx);
            want = canonical_reg(reg);
            break;
        }
        let mut idx = cmp_idx?;
        // Walk definitions back to the window start: copies
        // retarget `want`; immediate adjustments and a plain
        // displacement `lea` keep the register (the adjustment is
        // folded into the case values); anything else writing
        // `want` breaks the chain.
        while idx > start {
            idx -= 1;
            let ins = &self.ins[idx];
            let m = normalize_mnemonic(&ins.mnemonic);
            match m.as_str() {
                "jmp" | "ret" | "retn" | "retf" => return None,
                "call" => {
                    if matches!(
                        want.as_str(),
                        "rax" | "rcx" | "rdx" | "rsi" | "rdi" | "r8" | "r9" | "r10" | "r11"
                    ) {
                        return None;
                    }
                }
                "mov" | "movzx" | "movsx" | "movsxd" | "movabs" => {
                    let ops = split_operands(&ins.operands);
                    if ops.len() >= 2 && canonical_reg(ops[0].trim()) == want {
                        let src = ops[1].trim();
                        if !is_reg_token(src) {
                            return None;
                        }
                        want = canonical_reg(src);
                    }
                }
                "add" | "sub" => {
                    let ops = split_operands(&ins.operands);
                    if ops.len() == 2 && canonical_reg(ops[0].trim()) == want {
                        if parse_imm_token(ops[1].trim()).is_none() {
                            return None;
                        }
                    } else if ops.first().is_some_and(|d| canonical_reg(d.trim()) == want) {
                        return None;
                    }
                }
                "lea" => {
                    let ops = split_operands(&ins.operands);
                    if ops.len() == 2 && canonical_reg(ops[0].trim()) == want {
                        match parse_mem(ops[1].trim()) {
                            Some(mem) if mem.index.is_none() => match &mem.base {
                                Some(base) if is_reg_token(base) && base != "rip" => {
                                    want = canonical_reg(base);
                                }
                                _ => return None,
                            },
                            _ => return None,
                        }
                    }
                }
                _ => {
                    if writes(idx, &want) {
                        return None;
                    }
                }
            }
        }
        let base = want;
        // The lifter's current expression for `base` is its
        // window-start value only when nothing in the window wrote
        // it; otherwise fall back to its variable/register name.
        if !(start..jmp_idx).any(|i| writes(i, &base)) {
            if let Some(expr) = self.reg_expr.get(&base) {
                if is_simple_ident(expr) {
                    return Some(expr.clone());
                }
            }
        }
        if let Some(var) = self.reg_vars.get(&base) {
            return Some(var.clone());
        }
        if let Some(pos) = ARG_REGS.iter().position(|r| *r == base.as_str()) {
            return Some(format!("a{}", pos + 1));
        }
        Some(base)
    }

    /// Record a write to an argument register since the last call.
    fn mark_setup(&mut self, canon: &str) {
        if ARG_REGS.iter().any(|r| *r == canon) {
            self.setup_regs.insert(canon.to_string());
        }
    }

    fn emit_call(&mut self, ins: &Instruction, indent: u8, out: &mut Vec<PseudoLine>) {
        let callee = match ins.target {
            Some(t) => {
                (self.resolve_name)(t).unwrap_or_else(|| crate::model::Database::sub_name(t))
            }
            None => {
                let ops = split_operands(&ins.operands);
                let first = ops.first().cloned().unwrap_or_default();
                self.expr(&first, ins, false)
            }
        };
        // Arguments are the registers written since the previous call
        // (`setup_regs`, marked in emit_mov/emit_alu/lea), in order until
        // the first unwritten one. A register still holding its incoming
        // aN value was not written, so forwarding it unchanged loses that
        // argument; gcc -O0 always writes argument registers before a
        // call, so that case is the documented limitation.
        let mut args: Vec<String> = Vec::new();
        for reg in ARG_REGS {
            if !self.setup_regs.contains(reg) {
                break;
            }
            match self.reg_expr.get(reg).cloned() {
                Some(expr) => args.push(expr),
                None => break,
            }
        }
        self.setup_regs.clear();
        let call_expr = format!("{callee}({})", args.join(", "));
        // Clear argument/setup registers: the call clobbers them.
        for reg in SETUP_REGS {
            if reg != "rax" {
                self.reg_expr.remove(reg);
            }
        }
        let defer = self.call_result_used_next(ins);
        if defer {
            self.reg_expr.insert("rax".to_string(), call_expr);
        } else {
            out.push(PseudoLine::new(
                indent,
                format!("{call_expr};"),
                Some(ins.addr),
            ));
            self.reg_expr.insert("rax".to_string(), call_expr);
        }
        self.pending = None;
    }

    /// Does anything read eax/rax before it is overwritten (or a jump/call
    /// boundary)? Then the call expression defers to that read instead of
    /// becoming its own statement immediately.
    fn call_result_used_next(&self, ins: &Instruction) -> bool {
        let Some(start) = self.addr_to_idx.get(&ins.addr).copied() else {
            return false;
        };
        for next in &self.ins[start + 1..] {
            let ops = split_operands(&next.operands);
            let first = ops.first().map(|s| s.trim()).unwrap_or("");
            let writes_rax = matches!(next.mnemonic.as_str(), "mov" | "lea" | "xor" | "pop")
                && (first == "rax" || first == "eax" || first == "ax" || first == "al");
            let reads = ops.iter().any(|op| {
                op.split(',')
                    .any(|p| matches!(p.trim(), "rax" | "eax" | "ax" | "al"))
            });
            if reads && !writes_rax {
                return true;
            }
            if writes_rax || next.kind == InstrKind::Call || next.kind == InstrKind::Ret {
                return false;
            }
            if next.kind == InstrKind::CondJump || next.kind == InstrKind::Jump {
                return reads;
            }
        }
        false
    }

    fn emit_return(&mut self, ins: &Instruction, indent: u8, out: &mut Vec<PseudoLine>) {
        let rax = self.reg_expr.get("rax").cloned();
        let fp = self.reg_expr.get("xmm0").cloned();
        let chosen = match rax {
            Some(expr) if self.returns_value || expr_contains_value(&expr) => Some(expr),
            _ => fp.filter(|expr| expr_contains_value(expr) && expr != "xmm0"),
        };
        match chosen {
            Some(expr) => {
                if expr == "0"
                    || expr_contains_value(&expr)
                    || self.reg_expr.contains_key("rax") && expr != "rax"
                {
                    out.push(PseudoLine::new(
                        indent,
                        format!("return {expr};"),
                        Some(ins.addr),
                    ));
                    self.returns_value = true;
                } else {
                    out.push(PseudoLine::new(indent, "return;", Some(ins.addr)));
                }
            }
            None => out.push(PseudoLine::new(indent, "return;", Some(ins.addr))),
        }
        self.pending = None;
    }

    fn emit_normal(&mut self, ins: &Instruction, indent: u8, out: &mut Vec<PseudoLine>) {
        let ops = split_operands(&ins.operands);
        let m_owned = normalize_mnemonic(ins.mnemonic.trim_start_matches("rep ").trim());
        let m = m_owned.as_str();
        if self.emit_scalar_fp(ins, &ops, indent, out) {
            return;
        }
        match m {
            "nop" | "endbr64" | "endbr32" | "leave" | "cld" | "std" | "cli" | "sti" | "clc"
            | "stc" | "cdqe" | "cwde" | "cqo" | "cdq" | "cbw" | "wait" | "pushf" | "popf" => {}
            "push" => {}
            "pop" => {
                // Restoring a callee-saved register: no pseudocode line.
            }
            "cmp" | "test" => {
                if ops.len() >= 2 {
                    let left = self.expr(&ops[0], ins, false);
                    let right = self.expr(&ops[1], ins, false);
                    if m == "test" && (left == right || ops[0] == ops[1]) {
                        self.pending = Some(Pending {
                            left,
                            right: None,
                            nonzero: true,
                        });
                    } else {
                        self.pending = Some(Pending {
                            left,
                            right: Some(right),
                            nonzero: false,
                        });
                    }
                }
            }
            "mov" | "movzx" | "movsx" | "movsxd" | "movabs" => {
                self.emit_mov(ins, &ops, indent, out, m)
            }
            "lea" => {
                if ops.len() >= 2 {
                    let dst = canonical_reg(&ops[0]);
                    let value = self.expr(&ops[1], ins, true);
                    if SETUP_REGS.contains(&dst.as_str()) {
                        // Parenthesise address arithmetic so a later memory
                        // operand built on it reads as one pointer value.
                        let value = if value.contains(" + ")
                            || value.contains(" - ")
                            || value.contains(" * ")
                        {
                            format!("({value})")
                        } else {
                            value
                        };
                        self.mark_setup(&dst);
                        self.reg_expr.insert(dst, value);
                    } else if dst == "rsp" || dst == "rbp" {
                        self.reg_expr.insert(dst, value);
                    } else {
                        let var = self.reg_var(&dst, reg_width(&ops[0]));
                        self.reg_expr.insert(dst.clone(), var.clone());
                        out.push(PseudoLine::new(
                            indent,
                            format!("{var} = {value};"),
                            Some(ins.addr),
                        ));
                    }
                }
            }
            "add" | "sub" | "and" | "or" | "xor" | "adc" | "sbb" => {
                self.emit_alu(ins, &ops, indent, out, m);
            }
            "inc" | "dec" => {
                if let Some(dst) = ops.first() {
                    let dst = dst.trim();
                    let canon = canonical_reg(dst);
                    let compound = if m == "inc" { "+=" } else { "-=" };
                    if is_reg_token(dst) && SETUP_REGS.contains(&canon.as_str()) {
                        let old = match self.reg_expr.get(&canon).cloned() {
                            Some(old) => old,
                            None => self.reg_value(&canon),
                        };
                        let op = if m == "inc" { "+" } else { "-" };
                        self.reg_expr.insert(canon, format!("({old} {op} 1)"));
                    } else if !(is_reg_token(dst) && (canon == "rsp" || canon == "rbp")) {
                        let lhs = self.expr(dst, ins, false);
                        out.push(PseudoLine::new(
                            indent,
                            format!("{lhs} {compound} 1;"),
                            Some(ins.addr),
                        ));
                    }
                }
                self.pending = None;
            }
            "imul" | "mul" => {
                if ops.len() == 1 {
                    self.emit_implicit(ins, &ops, m);
                } else if ops.len() >= 2 {
                    self.emit_alu(ins, &ops, indent, out, m);
                }
            }
            "div" | "idiv" => {
                if ops.len() == 1 {
                    self.emit_implicit(ins, &ops, m);
                } else if ops.len() >= 2 {
                    self.emit_alu(ins, &ops, indent, out, m);
                }
            }
            "shl" | "shr" | "sal" | "sar" | "rol" | "ror" | "rcl" | "rcr" => {
                if ops.len() >= 2 {
                    self.emit_alu(ins, &ops, indent, out, m);
                }
            }
            "neg" | "not" => {
                if let Some(dst) = ops.first() {
                    let dst = dst.trim();
                    let sym = if m == "neg" { "-" } else { "~" };
                    let canon = canonical_reg(dst);
                    if is_reg_token(dst) && SETUP_REGS.contains(&canon.as_str()) {
                        // Defer: the symbolic value is not assignable text.
                        let old = match self.reg_expr.get(&canon).cloned() {
                            Some(old) => old,
                            None => self.reg_value(&canon),
                        };
                        self.reg_expr.insert(canon, format!("({sym}{old})"));
                    } else if !(is_reg_token(dst) && (canon == "rsp" || canon == "rbp")) {
                        let lhs = self.expr(dst, ins, false);
                        out.push(PseudoLine::new(
                            indent,
                            format!("{lhs} = {sym}{lhs};"),
                            Some(ins.addr),
                        ));
                    }
                }
            }
            _ if m.starts_with("set") && m.len() > 3 => {
                if let Some(dst) = ops.first() {
                    let cc = format!("j{}", &m[3..]);
                    let cond = self.condition(&cc, false);
                    let dst = dst.trim();
                    if is_reg_token(dst) {
                        let canon = canonical_reg(dst);
                        if canon != "rsp" && canon != "rbp" {
                            let var = self.reg_var(&canon, reg_width(dst));
                            self.reg_expr.insert(canon.clone(), var.clone());
                            out.push(PseudoLine::new(
                                indent,
                                format!("{var} = ({cond}) ? 1 : 0;"),
                                Some(ins.addr),
                            ));
                        }
                    } else {
                        let lhs = self.expr(dst, ins, false);
                        out.push(PseudoLine::new(
                            indent,
                            format!("{lhs} = ({cond}) ? 1 : 0;"),
                            Some(ins.addr),
                        ));
                    }
                }
                self.pending = None;
            }
            _ if m.starts_with("cmov") && m.len() > 4 && ops.len() >= 2 => {
                let cc = format!("j{}", &m[4..]);
                let cond = self.condition(&cc, false);
                let dst_raw = ops[0].trim().to_string();
                let rhs = self.expr(&ops[1], ins, false);
                let lhs = if is_reg_token(&dst_raw) {
                    let canon = canonical_reg(&dst_raw);
                    if canon == "rsp" || canon == "rbp" {
                        String::new()
                    } else if SETUP_REGS.contains(&canon.as_str()) {
                        // Materialise a deferred compound value first.
                        let var = self.reg_var(&canon, reg_width(&dst_raw));
                        match self.reg_expr.get(&canon).cloned() {
                            Some(old) if old != var => {
                                out.push(PseudoLine::new(
                                    indent,
                                    format!("{var} = {old};"),
                                    Some(ins.addr),
                                ));
                                self.reg_expr.insert(canon.clone(), var.clone());
                                var
                            }
                            _ => {
                                self.reg_expr.insert(canon.clone(), var.clone());
                                var
                            }
                        }
                    } else {
                        self.expr(&dst_raw, ins, false)
                    }
                } else {
                    self.expr(&dst_raw, ins, false)
                };
                if !lhs.is_empty() {
                    out.push(PseudoLine::new(
                        indent,
                        format!("if ( {cond} ) {lhs} = {rhs};"),
                        Some(ins.addr),
                    ));
                }
                self.pending = None;
            }
            _ if matches!(m, "movaps" | "movups" | "movd")
                && ops.iter().any(|o| o.contains("xmm")) =>
            {
                self.emit_mov(ins, &ops, indent, out, "mov");
            }
            // Undecoded byte directive (decoder desync / data in the code
            // stream): there is no C statement for a raw data byte.
            "db" => {}
            "hlt" => {
                out.push(PseudoLine::new(indent, "__halt();", Some(ins.addr)));
            }
            "tzcnt" | "lzcnt" | "bsf" | "bsr" if ops.len() >= 2 => {
                self.emit_bitscan(ins, &ops, indent, out, m);
            }
            _ if matches!(
                m,
                "movsb"
                    | "movsw"
                    | "movsd"
                    | "movsq"
                    | "cmpsb"
                    | "cmpsw"
                    | "cmpsd"
                    | "cmpsq"
                    | "stosb"
                    | "stosw"
                    | "stosd"
                    | "stosq"
                    | "lodsb"
                    | "lodsw"
                    | "lodsd"
                    | "lodsq"
                    | "scasb"
                    | "scasw"
                    | "scasd"
                    | "scasq"
            ) && ops.is_empty() =>
            {
                let rep = if ins.mnemonic.to_ascii_lowercase().starts_with("rep") {
                    "rep_"
                } else {
                    ""
                };
                let stem = &m[..m.len() - 1];
                let size = m.chars().last().unwrap_or('b');
                let (dst, src, cnt, val) = (
                    self.reg_value("rdi"),
                    self.reg_value("rsi"),
                    self.reg_value("rcx"),
                    self.reg_value("rax"),
                );
                let text = match stem {
                    "movs" => format!("__{rep}movs{size}({dst}, {src}, {cnt});"),
                    "cmps" => format!("__{rep}cmps{size}({src}, {dst}, {cnt});"),
                    "stos" => format!("__{rep}stos{size}({dst}, {val}, {cnt});"),
                    "scas" => format!("__{rep}scas{size}({dst}, {val}, {cnt});"),
                    _ => format!("__{rep}lods{size}({src});"),
                };
                out.push(PseudoLine::new(indent, text, Some(ins.addr)));
            }
            "cmpxchg" if ops.len() >= 2 => {
                let lhs = self.expr(&ops[0], ins, false);
                let rhs = self.expr(&ops[1], ins, false);
                out.push(PseudoLine::new(
                    indent,
                    format!("__cmpxchg({lhs}, {rhs});"),
                    Some(ins.addr),
                ));
            }
            "in" if ops.len() >= 2 => {
                let a = self.expr_or_raw(&ops[0], ins);
                let b = self.expr_or_raw(&ops[1], ins);
                out.push(PseudoLine::new(
                    indent,
                    format!("__in({a}, {b});"),
                    Some(ins.addr),
                ));
            }
            "out" if ops.len() >= 2 => {
                let a = self.expr_or_raw(&ops[0], ins);
                let b = self.expr_or_raw(&ops[1], ins);
                out.push(PseudoLine::new(
                    indent,
                    format!("__out({a}, {b});"),
                    Some(ins.addr),
                ));
            }
            "enter" if ops.len() >= 2 => {
                let a = self.expr_or_raw(&ops[0], ins);
                let b = self.expr_or_raw(&ops[1], ins);
                out.push(PseudoLine::new(
                    indent,
                    format!("__enter_frame({a}, {b});"),
                    Some(ins.addr),
                ));
            }
            "jmpf" if !ops.is_empty() => {
                let a = self.expr(&ops[0], ins, false);
                out.push(PseudoLine::new(
                    indent,
                    format!("__far_jump({a});"),
                    Some(ins.addr),
                ));
            }
            "syscall" => {
                out.push(PseudoLine::new(indent, "syscall();", Some(ins.addr)));
            }
            "int3" | "ud2" => {
                out.push(PseudoLine::new(indent, "__builtin_trap();", Some(ins.addr)));
            }
            "xchg" if ops.len() >= 2 => {
                let a = self.expr(&ops[0], ins, false);
                let b = self.expr(&ops[1], ins, false);
                out.push(PseudoLine::new(
                    indent,
                    format!("__xchg({a}, {b});"),
                    Some(ins.addr),
                ));
            }
            _ => {
                out.push(PseudoLine::new(
                    indent,
                    format!("/* {:X}: {} */", ins.addr, ins.text()),
                    Some(ins.addr),
                ));
            }
        }
        if !matches!(m, "cmp" | "test")
            && !matches!(m, "mov" | "movzx" | "movsx" | "movsxd" | "movabs" | "lea")
        {
            // ALU ops clobber the flags a pending cmp described; mov/lea do
            // not, and cmp/test set it above.
            if matches!(
                m,
                "add"
                    | "sub"
                    | "and"
                    | "or"
                    | "xor"
                    | "adc"
                    | "sbb"
                    | "imul"
                    | "mul"
                    | "div"
                    | "idiv"
                    | "rol"
                    | "ror"
                    | "rcl"
                    | "rcr"
                    | "shl"
                    | "shr"
                    | "sal"
                    | "sar"
                    | "neg"
                    | "not"
            ) {
                self.pending = None;
            }
        }
    }

    /// tzcnt/lzcnt/bsf/bsr: destination gets a builtin over the source
    /// (bsr counts from the top set bit, so `31 - __builtin_clz`).
    fn emit_bitscan(
        &mut self,
        ins: &Instruction,
        ops: &[String],
        indent: u8,
        out: &mut Vec<PseudoLine>,
        m: &str,
    ) {
        let dst_raw = ops[0].trim();
        let src = self.expr(&ops[1], ins, false);
        let value = match m {
            "tzcnt" | "bsf" => format!("__builtin_ctz({src})"),
            "bsr" => {
                let top = if reg_width(dst_raw) >= 8 { 63 } else { 31 };
                format!("({top} - __builtin_clz({src}))")
            }
            _ => format!("__builtin_clz({src})"),
        };
        if is_reg_token(dst_raw) {
            let canon = canonical_reg(dst_raw);
            if canon == "rsp" || canon == "rbp" {
                return;
            }
            if SETUP_REGS.contains(&canon.as_str()) {
                self.mark_setup(&canon);
                self.reg_expr.insert(canon, value);
                return;
            }
            let var = self.reg_var(&canon, reg_width(dst_raw));
            self.reg_expr.insert(canon, var.clone());
            out.push(PseudoLine::new(
                indent,
                format!("{var} = {value};"),
                Some(ins.addr),
            ));
            return;
        }
        let lhs = self.expr(dst_raw, ins, false);
        out.push(PseudoLine::new(
            indent,
            format!("{lhs} = {value};"),
            Some(ins.addr),
        ));
    }

    fn emit_mov(
        &mut self,
        ins: &Instruction,
        ops: &[String],
        indent: u8,
        out: &mut Vec<PseudoLine>,
        m: &str,
    ) {
        if ops.len() < 2 {
            return;
        }
        let dst_raw = ops[0].trim();
        let src_raw = ops[1].trim();
        let cast = match m {
            "movzx" | "movsx" | "movsxd" => {
                let w = movsxz_src_width(ins, src_raw);
                match (m == "movzx", w) {
                    (false, 1) => Some("__int8"),
                    (false, 2) => Some("__int16"),
                    (false, 4) => Some("__int32"),
                    (true, 1) => Some("unsigned __int8"),
                    (true, 2) => Some("unsigned __int16"),
                    (true, 4) => Some("unsigned __int32"),
                    _ => None,
                }
            }
            _ => None,
        };
        // Stack slot destination.
        if let Some(key) = slot_key(dst_raw) {
            let var = self.slot_var(&key);
            let rhs = self.expr(src_raw, ins, false);
            let rhs = match cast {
                Some(t) => format!("({t}){rhs}"),
                None => rhs,
            };
            if rhs != var {
                // Self-assignment of an argument slot (mov [rbp-x], rdi into
                // a1) carries no pseudocode line.
                let self_arg = self
                    .slots
                    .get(&key)
                    .is_some_and(|s| s.arg.is_some() && s.var == rhs);
                if !self_arg {
                    out.push(PseudoLine::new(
                        indent,
                        format!("{var} = {rhs};"),
                        Some(ins.addr),
                    ));
                }
            }
            return;
        }
        if is_reg_token(dst_raw) {
            let canon = canonical_reg(dst_raw);
            if canon == "rsp" || canon == "rbp" {
                return;
            }
            let rhs = self.expr(src_raw, ins, false);
            let rhs = match cast {
                Some(t) => format!("({t}){rhs}"),
                None => rhs,
            };
            if SETUP_REGS.contains(&canon.as_str()) {
                // A copy out of an argument register written during this
                // setup sequence is a staging transfer (`mov rdx, str;
                // mov rsi, rdx`): the source no longer holds an argument
                // of its own at the call, so stop counting it there.
                let src_canon = if is_reg_token(src_raw) {
                    canonical_reg(src_raw)
                } else {
                    String::new()
                };
                if ARG_REGS.contains(&src_canon.as_str())
                    && src_canon != canon
                    && self.setup_regs.contains(&src_canon)
                {
                    self.setup_regs.remove(&src_canon);
                }
                self.mark_setup(&canon);
                self.reg_expr.insert(canon, rhs);
                return;
            }
            let var = self.reg_var(&canon, reg_width(dst_raw));
            self.reg_expr.insert(canon.clone(), var.clone());
            if rhs != var {
                out.push(PseudoLine::new(
                    indent,
                    format!("{var} = {rhs};"),
                    Some(ins.addr),
                ));
            }
            return;
        }
        // Memory destination through a pointer / global.
        let lhs = self.expr(dst_raw, ins, false);
        let rhs = self.expr(src_raw, ins, false);
        let rhs = match cast {
            Some(t) => format!("({t}){rhs}"),
            None => rhs,
        };
        if lhs != rhs {
            out.push(PseudoLine::new(
                indent,
                format!("{lhs} = {rhs};"),
                Some(ins.addr),
            ));
        }
    }

    /// One-operand mul/imul/div/idiv: the implicit rax (quotient) and
    /// rdx (remainder) results, deferred like other setup-register ALU ops.
    fn emit_implicit(&mut self, ins: &Instruction, ops: &[String], op: &str) {
        let src = self.expr(&ops[0], ins, false);
        let old = match self.reg_expr.get("rax").cloned() {
            Some(old) => old,
            None => self.reg_value("rax"),
        };
        if op == "div" || op == "idiv" {
            self.reg_expr
                .insert("rax".to_string(), format!("({old} / {src})"));
            self.reg_expr
                .insert("rdx".to_string(), format!("({old} % {src})"));
        } else {
            self.reg_expr
                .insert("rax".to_string(), format!("({old} * {src})"));
            self.reg_expr.remove("rdx");
        }
    }

    fn emit_alu(
        &mut self,
        ins: &Instruction,
        ops: &[String],
        indent: u8,
        out: &mut Vec<PseudoLine>,
        op: &str,
    ) {
        if ops.len() < 2 {
            return;
        }
        let dst_raw = ops[0].trim();
        let canon = if is_reg_token(dst_raw) {
            canonical_reg(dst_raw)
        } else {
            String::new()
        };
        if canon == "rsp" || canon == "rbp" {
            return;
        }
        // xor reg, reg  =>  the classic zeroing idiom.
        if op == "xor"
            && is_reg_token(dst_raw)
            && !canon.is_empty()
            && canonical_reg(ops[1].trim()) == canon
        {
            if SETUP_REGS.contains(&canon.as_str()) {
                self.mark_setup(&canon);
                self.reg_expr.insert(canon.clone(), "0".to_string());
                if canon == "rax" {
                    self.returns_value = true;
                }
            } else {
                let var = self.reg_var(&canon, reg_width(dst_raw));
                self.reg_expr.insert(canon.clone(), var.clone());
                out.push(PseudoLine::new(
                    indent,
                    format!("{var} = 0;"),
                    Some(ins.addr),
                ));
            }
            return;
        }
        // Three-operand imul: dst = src * imm.
        let three_op = ops.len() >= 3 && matches!(op, "imul" | "mul");
        let rhs = if three_op {
            format!(
                "({} * {})",
                self.expr(&ops[1], ins, false),
                self.expr(&ops[2], ins, false)
            )
        } else {
            self.expr(&ops[1], ins, false)
        };
        if is_reg_token(dst_raw) && SETUP_REGS.contains(&canon.as_str()) {
            let sym = match op {
                "add" | "adc" => "+",
                "sub" | "sbb" => "-",
                "and" => "&",
                "or" => "|",
                "xor" => "^",
                "imul" | "mul" | "*=" => "*",
                "div" | "idiv" => "/",
                "shl" | "sal" | "<<=" => "<<",
                "shr" | "sar" | ">>=" => ">>",
                _ => "+",
            };
            let old = match self.reg_expr.get(&canon).cloned() {
                Some(old) => old,
                None => self.reg_value(&canon),
            };
            let new = if three_op {
                rhs.clone()
            } else {
                match op {
                    "rol" => format!("_rotl({old}, {rhs})"),
                    "ror" => format!("_rotr({old}, {rhs})"),
                    "rcl" => format!("_rcl({old}, {rhs})"),
                    "rcr" => format!("_rcr({old}, {rhs})"),
                    _ => format!("({old} {sym} {rhs})"),
                }
            };
            self.mark_setup(&canon);
            self.reg_expr.insert(canon, new);
            return;
        }
        let lhs = self.expr(dst_raw, ins, false);
        let text = if three_op {
            format!("{lhs} = {rhs};")
        } else {
            match op {
                "add" => format!("{lhs} += {rhs};"),
                "sub" => format!("{lhs} -= {rhs};"),
                "and" => format!("{lhs} &= {rhs};"),
                "or" => format!("{lhs} |= {rhs};"),
                "xor" => format!("{lhs} ^= {rhs};"),
                "adc" => format!("{lhs} = {lhs} + {rhs};"),
                "sbb" => format!("{lhs} = {lhs} - {rhs};"),
                "rol" => format!("{lhs} = _rotl({lhs}, {rhs});"),
                "ror" => format!("{lhs} = _rotr({lhs}, {rhs});"),
                "rcl" => format!("{lhs} = _rcl({lhs}, {rhs});"),
                "rcr" => format!("{lhs} = _rcr({lhs}, {rhs});"),
                // imul/mul/div/idiv and shifts: explicit `a = a op b`.
                _ => {
                    let sym = match op {
                        "imul" | "mul" | "*=" => "*",
                        "div" | "idiv" => "/",
                        "shl" | "sal" | "<<=" => "<<",
                        "shr" | "sar" | ">>=" => ">>",
                        _ => "+",
                    };
                    format!("{lhs} = {lhs} {sym} {rhs};")
                }
            }
        };
        out.push(PseudoLine::new(indent, text, Some(ins.addr)));
    }

    fn declarations(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen_vars: HashSet<String> = HashSet::new();
        // Stable slot layout from normalization: frame-base slots first,
        // nearest the frame base first, then other bases in first-seen
        // order (sort is stable).
        let mut keys: Vec<&String> = self.slot_order.iter().collect();
        keys.sort_by_key(|k| {
            self.slots
                .get(*k)
                .and_then(|s| s.frame.clone())
                .map(|(b, d)| (b != self.frame_base, -d))
                .unwrap_or((true, 0))
        });
        for key in keys {
            let Some(slot) = self.slots.get(key) else {
                continue;
            };
            if slot.arg.is_some() || slot.var.contains("->") {
                continue;
            }
            if !seen_vars.insert(slot.var.clone()) {
                continue;
            }
            let comment = match &slot.frame {
                Some((base, disp)) => {
                    if *disp < 0 {
                        format!(" // [{base}-{:X}h]", -disp)
                    } else if *disp > 0 {
                        format!(" // [{base}+{:X}h]", disp)
                    } else {
                        format!(" // [{base}]", base = base)
                    }
                }
                None => String::new(),
            };
            if slot.is_array {
                let size = self.array_size(key);
                out.push(format!("char {}[{size}];{comment}", slot.var));
            } else {
                out.push(format!("{} {};{comment}", slot_type(slot.width), slot.var));
            }
        }
        // Register-backed locals (rbx/r12... holds), in allocation order.
        let mut regs: Vec<(&String, &String)> = self.reg_vars.iter().collect();
        regs.sort_by_key(|(canon, _)| *canon);
        for (canon, var) in regs {
            if seen_vars.contains(var) {
                continue;
            }
            let width = self.reg_var_width.get(canon).copied().unwrap_or(4);
            out.push(format!("{} {}; // {canon}", slot_type(width), var));
        }
        out
    }

    fn array_size(&self, key: &str) -> usize {
        // Distance to the next-higher slot on the same frame base, else 16.
        let Some(frame) = self.slots.get(key).and_then(|s| s.frame.clone()) else {
            return 16;
        };
        let (base, disp) = frame;
        let mut best: Option<i64> = None;
        for slot in self.slots.values() {
            if let Some((b, d)) = &slot.frame {
                if *b == base && *d > disp {
                    best = Some(match best {
                        None => *d,
                        Some(cur) => cur.min(*d),
                    });
                }
            }
        }
        match best {
            Some(next) => (next - disp).max(1) as usize,
            None => 16,
        }
    }

    fn prototype(&self) -> String {
        if self.name == "main" {
            return "int __cdecl main(int argc, char **argv, char **envp)".to_string();
        }
        if self.name == "_start" {
            return "void __noreturn _start()".to_string();
        }
        let ret = if self.returns_value {
            if self.used_64bit_regs {
                "__int64"
            } else {
                "int"
            }
        } else {
            "int"
        };
        if self.msvc_like {
            // MSVC order rcx, rdx, r8, r9 = ARG_REGS indices 3, 2, 4, 5,
            // contiguous from the first incoming register.
            let mut args: Vec<String> = Vec::new();
            for (n, idx) in [3usize, 2, 4, 5].iter().enumerate() {
                if !self.arg_incoming.get(*idx).copied().unwrap_or(false) {
                    break;
                }
                let ty = if self.arg_pointer.contains(idx) {
                    "char *"
                } else if self.slot_arg_width(*idx).is_some_and(|w| w >= 8) {
                    "__int64"
                } else if self.slot_arg_width(*idx) == Some(4) {
                    "int"
                } else {
                    "__int64"
                };
                let fallback = format!("a{}", n + 1);
                let aname = self
                    .arg_names
                    .get(idx)
                    .map(|s| s.as_str())
                    .unwrap_or(&fallback);
                args.push(format!("{ty} {aname}"));
            }
            if !args.is_empty() {
                return format!("{ret} __fastcall {}({})", self.name, args.join(", "));
            }
        }
        // SysV: every classified-incoming register (plus anything the
        // lift still observed) counts, filled contiguously like before.
        let mut present = self.observed_args.clone();
        for (i, inc) in self.arg_incoming.iter().enumerate() {
            if *inc {
                present.insert(i);
            }
        }
        let max_arg = present.iter().max().copied();
        let nargs = max_arg.map(|m| m + 1).unwrap_or(0);
        if nargs == 0 {
            return format!("{ret} __fastcall {}()", self.name);
        }
        let mut args: Vec<String> = Vec::new();
        for n in 0..nargs {
            let ty = if self.arg_pointer.contains(&n) {
                "char *"
            } else if self.slot_arg_width(n).is_some_and(|w| w >= 8) {
                "__int64"
            } else if self.slot_arg_width(n) == Some(4) {
                "int"
            } else {
                "__int64"
            };
            let fallback = format!("a{}", n + 1);
            let aname = self
                .arg_names
                .get(&n)
                .map(|s| s.as_str())
                .unwrap_or(&fallback);
            args.push(format!("{ty} {aname}"));
        }
        format!("{ret} __fastcall {}({})", self.name, args.join(", "))
    }

    fn slot_arg_width(&self, arg: usize) -> Option<usize> {
        self.slots
            .values()
            .find(|s| s.arg == Some(arg))
            .map(|s| s.width)
            .filter(|w| *w > 0)
    }
}
