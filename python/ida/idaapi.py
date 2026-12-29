"""IDA-compatible Python API shim backed by the
DecompilationCraft broker (see docs/PYTHON_API.md).

Covers the commonly used IDAPython surface: database info, names,
functions, instructions/disassembly, bytes and strings, heads,
cross-references, segments, comments, search, structures and
output. Anything not implemented here raises
``NotImplementedError`` naming the IDA entry point (module-level
``__getattr__``), never a silently wrong stub.

Where this database has no model for an IDA concept (debugger,
typeinfo editing, ...), the function raises
``NotImplementedError`` explicitly. See the coverage table in
docs/PYTHON_API.md. This module only works under
``decompilation-craft --python``; see ``dc_broker``.
"""

import dc_broker as _broker

BADADDR = 0xFFFFFFFFFFFFFFFF

# inf attributes understood by the host (symbolic names are the
# supported interface; raw numeric values follow this table).
INF_MIN_EA = 0
INF_MAX_EA = 1
INF_ENTRYPOINT = 2
INF_START_EA = 3

# Segment permissions (IDA SEGPERM_*).
SEGPERM_READ = 1
SEGPERM_WRITE = 2
SEGPERM_EXEC = 4
SEGPERM_FULL = 7

# Operand types (IDA o_*), as reported by get_op_type/decode_insn.
o_void = 0
o_reg = 1
o_mem = 2
o_phrase = 3
o_displ = 4
o_imm = 5
o_far = 6
o_near = 7

# Name flags accepted by set_name (currently ignored: the host
# records the name as given).
SN_NOCHECK = 1
SN_NONPUBLIC = 2
SN_PUBLIC = 4
SN_NOWARN = 8
SN_LOCAL = 16
SN_AUTO = 32
SN_DUMMY = 64
SN_FASTLD = 4096

# Cross-reference types (IDA fl_*/dr_*). `iscode` on xref objects
# is authoritative; treat the numeric type as approximate.
dr_O = 1
dr_W = 2
dr_R = 3
dr_T = 4
dr_S = 5
fl_CF = 16
fl_CN = 17
fl_JF = 18
fl_JN = 19
fl_F = 20
fl_I = 21

# ida_search flags (only SEARCH_DOWN/SEARCH_UP are honoured).
SEARCH_DOWN = 1
SEARCH_UP = 2
SEARCH_CASE = 4
SEARCH_REGEX = 8
SEARCH_BRK = 16


class func_t:
    """Function object (subset of IDA's func_t)."""

    def __init__(self, data):
        self.ea = data["ea"]
        self.start_ea = data["ea"]
        self.end_ea = data["end"]
        self.name = data.get("name", "")
        self.size = data.get("size", self.end_ea - self.start_ea)
        self.prototype = data.get("prototype", "") or data.get("signature", "")
        # Verbatim payload signature (host sends it as "signature",
        # duplicating "prototype"); falls back to that same verbatim
        # prototype string — never synthesised from the name.
        self.signature = data.get("signature", "") or self.prototype
        self.flags = 0

    def __repr__(self):
        return "<func_t %s(0x%x-0x%x)>" % (self.name, self.start_ea, self.end_ea)


class segment_t:
    """Segment object (subset of IDA's segment_t)."""

    def __init__(self, data):
        self.ea = data["ea"]
        self.start_ea = data["ea"]
        self.end_ea = data["end"]
        self.org = data["ea"]
        self.name = data.get("name", "")
        self.size = data.get("size", self.end_ea - self.start_ea)
        self.perm = data.get("perm", SEGPERM_READ)
        self.executable = bool(self.perm & SEGPERM_EXEC)
        self.writable = bool(self.perm & SEGPERM_WRITE)
        self.sel = 0
        self.bitness = 0
        self.align = 0
        self.comb = 0
        self.type = 0

    def __repr__(self):
        return "<segment_t %s 0x%x-0x%x>" % (self.name, self.start_ea, self.end_ea)


class op_t:
    """One instruction operand (subset of IDA's op_t)."""

    def __init__(self, optype=o_void, value=0, addr=0, text=""):
        self.type = optype
        self.value = value
        self.addr = addr
        self.text = text
        self.reg = 0
        self.n = 0

    def __repr__(self):
        return "<op_t type=%d value=0x%x text=%r>" % (self.type, self.value, self.text)


class insn_t:
    """Decoded instruction (subset of IDA's insn_t)."""

    def __init__(self, data):
        self.ea = data["ea"]
        self.size = data.get("size", 0)
        self.itype = 0
        self.mnem = data.get("mnem", "")
        self.disasm = data.get("disasm", "")
        self.operands = data.get("operands", "")
        self.target = data.get("target")
        self.rip_target = data.get("rip_target")
        # Host InstrKind debug name ("Call"/"Jump"/"CondJump"/...).
        self.kind = data.get("kind", "")
        pieces = [p.strip() for p in self.operands.split(",")] if self.operands else []
        self.ops = [None] * 8
        for index, piece in enumerate(pieces[:8]):
            self.ops[index] = _make_op(self, index, piece)
        for index in range(len(pieces), 8):
            self.ops[index] = op_t()

    def get_op(self, index):
        return self.ops[index] if 0 <= index < len(self.ops) else op_t()

    def __repr__(self):
        return "<insn_t 0x%x %s>" % (self.ea, self.disasm)


class xrefblk_t:
    """Iterator over xrefs to/from one address (IDA xrefblk_t).

    Usage mirrors IDA::

        xb = idaapi.xrefblk_t()
        ok = xb.first_to(ea)
        while ok:
            ...
            ok = xb.next_to()

    Attributes after a successful step: ``frm``, ``to``, ``type``
    and ``iscode``.
    """

    def __init__(self):
        self.frm = BADADDR
        self.to = BADADDR
        self.type = 0
        self.iscode = False
        self._items = []
        self._index = 0

    def _step(self):
        if self._index >= len(self._items):
            return False
        item = self._items[self._index]
        self._index += 1
        self.frm = item["frm"]
        self.to = item["to"]
        self.type = item["type"]
        self.iscode = bool(item["iscode"])
        return True

    def first_to(self, ea):
        self._items = _broker.call("xrefs_to", ea)
        self._index = 0
        return self._step()

    def next_to(self):
        return self._step()

    def first_from(self, ea):
        self._items = _broker.call("xrefs_from", ea)
        self._index = 0
        return self._step()

    def next_from(self):
        return self._step()


def _idc(name, *args):
    return _broker.call_idc(name, *args)


def _badaddr(value):
    return BADADDR if value in (-1, None) else value


# ---------------------------------------------------------------- info

def get_inf_attr(attr):
    return _idc("get_inf_attr", attr)


def get_min_ea():
    return get_inf_attr(INF_MIN_EA)


def get_max_ea():
    return get_inf_attr(INF_MAX_EA)


def inf_get_min_ea():
    return get_min_ea()


def inf_get_max_ea():
    return get_max_ea()


def inf_get_entry_point():
    return _idc("get_inf_attr", INF_ENTRYPOINT)


def get_entry_point():
    return inf_get_entry_point()


def get_input_file_path():
    return _broker.call("info").get("input_path", "")


def get_root_filename():
    path = get_input_file_path()
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def MinEA():
    return get_min_ea()


def MaxEA():
    return get_max_ea()


# ---------------------------------------------------------------- names

_name_cache = None


def _names():
    global _name_cache
    if _name_cache is None:
        _name_cache = {}
        for item in _broker.call("names"):
            _name_cache.setdefault(item["ea"], item["name"])
    return _name_cache


def get_name(ea, flags=0):
    """Name at `ea`, or "" when unnamed (IDA semantics)."""
    return _names().get(ea, "")


# IDA also spells this get_ea_name(ea, flags=0).
get_ea_name = get_name


def set_name(ea, name, flags=0):
    """Rename `ea` to `name`; flags are accepted and ignored."""
    ok = _idc("set_name", ea, name)
    _names()[ea] = name
    return bool(ok)


def loc_by_name(name):
    return _badaddr(_idc("LocByName", name))


def get_name_ea(from_ea, name, flags=0):
    """Address of `name` (searched database-wide; `from_ea`/`flags`
    accepted for IDA signature compatibility and ignored)."""
    return loc_by_name(name)


def get_name_ea_simple(name):
    return loc_by_name(name)


# ---------------------------------------------------------------- functions

def get_func(ea):
    data = _broker.call("function_at", ea)
    return func_t(data) if data else None


def get_func_name(ea):
    func = get_func(ea)
    return func.name if func else ""


def get_first_func():
    return _badaddr(_idc("get_first_func"))


def get_next_func(ea):
    return _badaddr(_idc("get_next_func", ea))


def get_prev_func(ea):
    return _badaddr(_idc("get_prev_func", ea))


def find_func_end(ea):
    return _badaddr(_idc("FindFuncEnd", ea))


def get_func_flags(func):
    """Function flags; this model has no thunk/extern flags, so 0."""
    return 0


def add_func(ea, end=BADADDR, flags=0):
    """Create a function at `ea` (optionally ending at `end`;
    `flags` is accepted and ignored), via the IDC host's
    `add_func` over the broker database. Returns the new
    function's `func_t` (looked up afresh, so it is the function
    now starting at `ea`), or `None` when creation fails (e.g.
    `ea` outside every segment, or an invalid `end`)."""
    if end in (BADADDR, -1, None):
        ok = _idc("add_func", ea)
    else:
        ok = _idc("add_func", ea, end)
    if not ok:
        return None
    func = get_func(ea)
    if func is None or func.start_ea != ea:
        return None
    _names().setdefault(ea, func.name)
    return func


create_func = add_func


def del_func(ea):
    """Delete the function containing `ea` (its start need not be
    `ea`), via the IDC host's `del_func`. `True` when a function
    was removed."""
    removed = bool(_idc("del_func", ea))
    if removed:
        _names().pop(ea, None)
    return removed


# ---------------------------------------------------------------- disassembly

_REGISTERS = {
    "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "ax", "bx", "cx", "dx",
    "si", "di", "sp", "bp", "eax", "ebx", "ecx", "edx", "esi", "edi", "esp",
    "ebp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
}
_REGISTERS.update("r%d" % n for n in range(8, 16))
_REGISTERS.update("r%dd" % n for n in range(8, 16))
_REGISTERS.update("r%dw" % n for n in range(8, 16))
_REGISTERS.update("r%db" % n for n in range(8, 16))
_REGISTERS.update("xmm%d" % n for n in range(8, 16))
_REGISTERS.update("ymm%d" % n for n in range(16))
_REGISTERS.update(("rip", "eip"))
_REGISTERS.update(
    "a0 a1 a2 a3 a4 a5 a6 a7 t0 t1 t2 t3 t4 t5 t6 s0 s1 s2 s3 s4 s5 s6 s7".split()
)


def _instruction(ea):
    return _broker.call("instruction_at", ea)


# Host InstrKind values whose operand 0 is a direct branch/call
# target (the host only sets `target` for these).
_BRANCH_KINDS = {"Call", "Jump", "CondJump"}


def _make_op(insn, index, piece):
    value = 0
    text = piece
    target = insn.target if index == 0 else None
    rip = insn.rip_target
    # Direct branch/call target: a near reference. Gated on the
    # host-reported kind, not operand position alone, so a model
    # `target` on a non-branch instruction cannot force o_near.
    if target is not None and getattr(insn, "kind", "") in _BRANCH_KINDS:
        return op_t(o_near, target, target, text)
    if rip is not None and "[" in piece:
        return op_t(o_displ, rip, rip, text)
    stripped = piece.strip()
    if stripped.lower() in _REGISTERS:
        return op_t(o_reg, 0, 0, text)
    try:
        value = int(stripped.replace(" ", ""), 0)
        return op_t(o_imm, value, 0, text)
    except ValueError:
        pass
    if "[" in piece:
        return op_t(o_mem, rip or 0, rip or 0, text)
    # Two-token immediate forms ("i32.const 42", "push 0x10" as a
    # single comma-piece): the trailing token is the constant.
    tokens = stripped.split()
    if len(tokens) >= 2:
        try:
            value = int(tokens[-1], 0)
            return op_t(o_imm, value, 0, text)
        except ValueError:
            pass
    return op_t(o_near if _idc_ok_name(piece) else o_void, value, 0, text)


def _idc_ok_name(piece):
    # A bare identifier operand: treat as a near reference only
    # when it resolves to a known address.
    name = piece.strip()
    if not name or not (name[0].isalpha() or name[0] in "_$"):
        return False
    return loc_by_name(name) != BADADDR


def get_flags(ea):
    return _idc("get_flags", ea)


def get_op_type(ea, n):
    insn = _instruction(ea)
    if not insn:
        return o_void
    view = insn_t(insn)
    return view.get_op(n).type


def get_operand_value(ea, n):
    return _idc("get_operand_value", ea, n)


def print_insn_mnem(ea):
    return _idc("print_insn_mnem", ea)


def print_operand(ea, n):
    return _idc("GetOpnd", ea, n)


def generate_disasm_line(ea, flags=0, prefix="", use_comment=True):
    return _idc("get_disasm", ea)


# Legacy spellings.
GetDisasm = generate_disasm_line


def get_disasm(ea):
    return _idc("get_disasm", ea)


def decode_insn(ea):
    data = _instruction(ea)
    return insn_t(data) if data else None


# ---------------------------------------------------------------- heads/items

def get_item_size(ea):
    return _idc("get_item_size", ea)


def next_head(ea, max_ea=BADADDR):
    result = _badaddr(_idc("next_head", ea))
    if result != BADADDR and max_ea != BADADDR and result >= max_ea:
        return BADADDR
    return result


def prev_head(ea, min_ea=0):
    result = _badaddr(_idc("prev_head", ea))
    if result != BADADDR and result < min_ea:
        return BADADDR
    return result


def next_item(ea, max_ea=BADADDR):
    return next_head(ea, max_ea)


def prev_item(ea, min_ea=0):
    return prev_head(ea, min_ea)


# ---------------------------------------------------------------- xrefs

def get_first_cref_from(ea):
    return _badaddr(_idc("get_first_cref_from", ea))


def get_next_cref_from(ea, current):
    return _badaddr(_idc("next_cref_from", ea, current))


def get_first_cref_to(ea):
    return _badaddr(_idc("get_first_cref_to", ea))


def get_next_cref_to(ea, current):
    return _badaddr(_idc("next_cref_to", ea, current))


def get_first_dref_from(ea):
    return _badaddr(_idc("get_first_dref_from", ea))


def get_next_dref_from(ea, current):
    return _badaddr(_idc("next_dref_from", ea, current))


def _first_dref_to(ea, current=None):
    refs = [x["frm"] for x in _broker.call("xrefs_to", ea) if not x["iscode"]]
    if current is None:
        return refs[0] if refs else BADADDR
    later = [frm for frm in refs if frm > current]
    return later[0] if later else BADADDR


def get_first_dref_to(ea):
    return _first_dref_to(ea)


def get_next_dref_to(ea, current):
    return _first_dref_to(ea, current)


def add_cref(frm, to, type_=fl_F):
    """Record a script-added xref, merged into xrefs_to/xrefs_from
    and the get_first/next_cref/dref_* walks. `type_` is an
    `fl_*`/`dr_*` code (`dr_*` = data ref, the rest code).
    Returns `False` for `BADADDR` ends, `True` when the ref is
    recorded or already exists (derived or added). Derived refs
    cannot be removed; see `del_cref`."""
    return bool(_broker.call("add_cref", frm, to, int(type_)))


def del_cref(frm, to, type_=fl_F):
    """Remove a script-added xref exactly matching (`frm`, `to`,
    `type_`). Returns `True` when one was removed; instruction-
    derived refs are not deletable and yield `False`."""
    return bool(_broker.call("del_cref", frm, to, int(type_)))


# ---------------------------------------------------------------- bytes/strings

def get_byte(ea):
    return _idc("get_byte", ea)


def get_word(ea):
    return _idc("get_word", ea)


def get_dword(ea):
    return _idc("get_dword", ea)


def get_qword(ea):
    return _idc("get_qword", ea)


def get_bytes(ea, size, flags=0):
    """Bytes at `ea`, or None outside every segment. A request
    running past the segment end returns what is available."""
    result = _broker.call("read_bytes", ea, size)
    if not result.get("exists"):
        return None
    return result.get("data") or b""


def patch_bytes(ea, data):
    """Patch `data` at `ea` (must fit inside its segment)."""
    return bool(_broker.call("patch_bytes", ea, bytes(data)))


def get_strlit_contents(ea, length=-1, flags=0):
    """String bytes at `ea`, or None when no string is found there.
    `length`/`flags` are accepted and ignored (host semantics)."""
    text = _idc("get_strlit_contents", ea)
    if isinstance(text, (bytes, bytearray)):
        return bytes(text) or None
    if not text:
        return None
    return str(text).encode("utf-8", "surrogateescape")


def is_code(ea):
    return _instruction(ea) is not None


def is_data(ea):
    if is_code(ea):
        return False
    return _broker.call("segment_at", ea) is not None


def is_unknown(ea):
    return _broker.call("segment_at", ea) is None


def is_func(ea):
    func = get_func(ea)
    return func is not None and func.start_ea == ea


# ---------------------------------------------------------------- segments

def get_segment(ea):
    data = _broker.call("segment_at", ea)
    return segment_t(data) if data else None


def get_segm_by_name(name):
    data = _broker.call("segment_by_name", name)
    return segment_t(data) if data else None


def get_segm_name(ea):
    seg = get_segment(ea.ea if isinstance(ea, segment_t) else ea)
    return seg.name if seg else ""


def get_first_seg():
    return _badaddr(_idc("get_first_seg"))


def get_next_seg(ea):
    return _badaddr(_idc("get_next_seg", ea))


def _seg_ea(seg_or_ea):
    return seg_or_ea.start_ea if isinstance(seg_or_ea, segment_t) else seg_or_ea


def get_segm_start(seg_or_ea):
    seg = get_segment(_seg_ea(seg_or_ea))
    return seg.start_ea if seg else BADADDR


def get_segm_end(seg_or_ea):
    seg = get_segment(_seg_ea(seg_or_ea))
    return seg.end_ea if seg else BADADDR


def get_segm_qty():
    return len(_broker.call("segments"))


def get_segm_by_sel(sel):
    """Segment for selector `sel`. Selectors are not modelled
    (`segment_t.sel` is always 0), so `sel` is matched as the
    segment index in stored order. `None` when out of range."""
    try:
        index = int(sel)
    except (TypeError, ValueError):
        return None
    segments = _broker.call("segments")
    if 0 <= index < len(segments):
        return segment_t(segments[index])
    return None


def set_segm_name(seg_or_ea, name):
    """Rename the segment containing `seg_or_ea` (a `segment_t` or
    an address in it). `False` when no segment contains it."""
    return bool(_broker.call("set_segment_name", _seg_ea(seg_or_ea), str(name)))


set_segment_name = set_segm_name


def add_segm(ea, end, name="", flags=0):
    """Add a zero-filled segment `[ea, end)`. Only `SEGPERM_EXEC` /
    `SEGPERM_WRITE` bits of `flags` are honoured. Returns `False`
    (nothing added) for an empty/oversized range (host cap 16 MiB)
    or one overlapping an existing segment."""
    return bool(_broker.call("add_segment", ea, end, str(name), int(flags)))


add_segment = add_segm


# ---------------------------------------------------------------- comments

def get_cmt(ea, repeatable=False):
    return _idc("get_cmt", ea)


def set_cmt(ea, comment, repeatable=False):
    return bool(_idc("set_cmt", ea, comment))


def del_cmt(ea, repeatable=False):
    return set_cmt(ea, "", repeatable)


# ---------------------------------------------------------------- search

def find_binary(start_ea, end_ea, pattern, radix=16, flags=0):
    """First match of `pattern` in [start_ea, end_ea), or BADADDR.

    `pattern` is the IDA text form ("48 8B ?? 05", nibble wildcards
    allowed, radix 16; eight binary digits per byte for radix 2)
    or raw bytes (exact match). `flags` is accepted and ignored.
    """
    if isinstance(pattern, (bytes, bytearray)):
        pattern = " ".join("%02X" % b for b in pattern)
        radix = 16
    if end_ea == BADADDR:
        end_ea = -1
    if isinstance(end_ea, int) and end_ea > 0x7FFFFFFFFFFFFFFF:
        end_ea = -1
    return _badaddr(_idc("FindBinary", start_ea, end_ea, pattern, radix, flags))


def find_text(start_ea, y, x, needle, flags=0):
    """First head at/after `start_ea` whose disassembly contains
    `needle` (case-sensitive), or BADADDR. SEARCH_UP is not
    honoured (forward search only)."""
    return _badaddr(_idc("FindText", start_ea, y, x, needle))


# ---------------------------------------------------------------- structures

def get_struc_id(name):
    return _idc("GetStrucId", name)


def add_struc(name):
    return _idc("AddStruc", name)


def get_struc_size(sid):
    return _idc("GetStrucSize", sid)


def del_struc(sid):
    return bool(_idc("DelStruc", sid))


def set_struc_name(sid, name):
    return bool(_idc("SetStrucName", sid, name))


# ---------------------------------------------------------------- output/misc

def msg(*args):
    """Write to the output pane (stdout in --python mode).

    One argument is printed as-is; several arguments are
    %-formatted like C printf when the first is a string.
    """
    if not args:
        return None
    if len(args) == 1:
        text = str(args[0])
    elif isinstance(args[0], str):
        try:
            text = args[0] % args[1:]
        except Exception:
            text = " ".join(str(a) for a in args)
    else:
        text = " ".join(str(a) for a in args)
    _broker.call("msg", text)
    return None


def warning(text):
    msg(str(text))


def info(text):
    msg(str(text))


def qexit(code=0):
    raise SystemExit(code)


def batch(enable):
    return _idc("Batch", 1 if enable else 0)


def get_screen_ea():
    ea = _idc("ScreenEA")
    return BADADDR if ea == -1 else ea


def jumpto(ea, op_num=-1, flags=0):
    raise NotImplementedError(
        "idaapi.jumpto: there is no interactive screen in --python mode"
    )


def ask_yn(default_value, prompt):
    raise NotImplementedError(
        "idaapi.ask_yn: interactive dialogs are not available in "
        "--python mode (use the legacy idc.AskYN headless default)"
    )


def __getattr__(name):
    if name.startswith("__"):
        # Import machinery probes dunders such as __path__ via
        # hasattr(); those must look absent, not unimplemented.
        raise AttributeError(name)
    raise NotImplementedError(
        "idaapi.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
