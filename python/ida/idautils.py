"""IDA-compatible `idautils` iterator shim (see idaapi.py and
docs/PYTHON_API.md for semantics and limits).

All iterators are materialised lists behind the broker; that is
fine for the database sizes this tool loads headlessly.
"""

import dc_broker as _broker
import idaapi
from idaapi import BADADDR, segment_t

# XrefsTo/XrefsFrom filter flags (subset of IDA's).
XREF_ALL = 0
XREF_CODE = 1
XREF_DATA = 2


class XrefInfo:
    """One cross-reference (subset of IDA's xrefblk results)."""

    def __init__(self, data):
        self.frm = data["frm"]
        self.to = data["to"]
        self.type = data.get("type", 0)
        self.iscode = bool(data.get("iscode", False))
        # IDA spells these both ways in different APIs.
        self.is_code = self.iscode

    def __repr__(self):
        return "<XrefInfo 0x%x -> 0x%x type=%d iscode=%s>" % (
            self.frm, self.to, self.type, self.iscode)


class StringItem:
    """One found string (subset of IDA's StringItem)."""

    def __init__(self, data):
        self.ea = data["ea"]
        self.length = data.get("len", len(data.get("text", "")))
        self.text = data.get("text", "").encode("utf-8", "surrogateescape")
        self.strtype = 0

    def __str__(self):
        return self.text.decode("utf-8", "replace")

    def __repr__(self):
        return "<StringItem 0x%x %r>" % (self.ea, str(self))


def Functions(min_ea=0, max_ea=BADADDR):
    """Function start addresses in [min_ea, max_ea)."""
    if min_ea is None:
        min_ea = 0
    if max_ea is None:
        max_ea = BADADDR
    for func in _broker.call("list_functions"):
        if func["ea"] >= min_ea and (max_ea == BADADDR or func["ea"] < max_ea):
            yield func["ea"]


def Heads(start=BADADDR, end=BADADDR):
    """Item head addresses in [start, end). Defaults cover all."""
    if start is None or start == BADADDR:
        start = 0
    if end is None:
        end = BADADDR
    for ea in _broker.call("heads", start, end):
        yield ea


def FuncItems(func_ea):
    """Head addresses inside the function at `func_ea`."""
    func = idaapi.get_func(func_ea)
    if func is None:
        return
    yield from Heads(func.start_ea, func.end_ea)


def Names():
    """(ea, name) pairs for every named address, in address order."""
    for item in _broker.call("names"):
        yield item["ea"], item["name"]


def Strings():
    for item in _broker.call("strings"):
        yield StringItem(item)


def _xrefs(verb, ea, flags):
    for data in _broker.call(verb, ea):
        xref = XrefInfo(data)
        if flags == XREF_CODE and not xref.iscode:
            continue
        if flags == XREF_DATA and xref.iscode:
            continue
        yield xref


def XrefsTo(ea, flags=0):
    yield from _xrefs("xrefs_to", ea, flags)


def XrefsFrom(ea, flags=0):
    yield from _xrefs("xrefs_from", ea, flags)


def CodeRefsTo(ea, flow=1):
    """Source addresses of code xrefs to `ea`. `flow=0` excludes
    ordinary flow references (`fl_F`)."""
    for xref in _xrefs("xrefs_to", ea, XREF_CODE):
        if not flow and xref.type == idaapi.fl_F:
            continue
        yield xref.frm


def CodeRefsFrom(ea, flow=1):
    """Target addresses of code xrefs from `ea`. `flow=0` excludes
    ordinary flow references (`fl_F`)."""
    for xref in _xrefs("xrefs_from", ea, XREF_CODE):
        if not flow and xref.type == idaapi.fl_F:
            continue
        yield xref.to


def DataRefsTo(ea):
    """Source addresses of data xrefs to `ea`."""
    for xref in _xrefs("xrefs_to", ea, XREF_DATA):
        yield xref.frm


def DataRefsFrom(ea):
    """Target addresses of data xrefs from `ea`."""
    for xref in _xrefs("xrefs_from", ea, XREF_DATA):
        yield xref.to


def Segs():
    """Segment start addresses."""
    for seg in _broker.call("segments"):
        yield seg["ea"]


def Segments():
    """segment_t objects for every segment."""
    for seg in _broker.call("segments"):
        yield segment_t(seg)


def Entries():
    """(index, ea, name) for entry points and imports. Index is
    0-based, matching IDA's enumeration order here."""
    for item in _broker.call("entry_points"):
        yield item["ordinal"] - 1, item["ea"], item["name"]


def Structs():
    """(ordinal, sid, name) for each local struct (LocalTypes).
    This model has a flat LocalType list, so ordinal == sid."""
    for item in _broker.call("structs"):
        yield item["id"], item["id"], item["name"]


def StructMembers(sid):
    """(offset, name, size) for each member of struct `sid`.
    Raises Exception when no struct has that id (as IDA does)."""
    for item in _broker.call("structs"):
        if item["id"] == sid:
            for member in item.get("members", []):
                yield member["offset"], member["name"], member["size"]
            return
    raise Exception("No structure with ID: 0x%x" % sid)


def DecodeInstruction(ea):
    """Decoded `insn_t` at `ea`, or None."""
    return idaapi.decode_insn(ea)


def DecodePreviousInstruction(ea):
    """Decoded instruction at the previous head, or None."""
    prev = idaapi.prev_head(ea)
    if prev == BADADDR:
        return None
    return idaapi.decode_insn(prev)


_XREF_TYPE_NAMES = {
    idaapi.dr_O: "Data_Offset",
    idaapi.dr_W: "Data_Write",
    idaapi.dr_R: "Data_Read",
    idaapi.dr_T: "Data_Text",
    idaapi.dr_S: "Data_Informational",
    idaapi.fl_CF: "Code_Far_Call",
    idaapi.fl_CN: "Code_Near_Call",
    idaapi.fl_JF: "Code_Far_Jump",
    idaapi.fl_JN: "Code_Near_Jump",
    idaapi.fl_F: "Ordinary_Flow",
    idaapi.fl_I: "Code_User",
}


def XrefTypeName(typecode):
    """Readable name for an xref type code."""
    if typecode not in _XREF_TYPE_NAMES:
        raise AssertionError("unknown reference type %d" % typecode)
    return _XREF_TYPE_NAMES[typecode]


def GetDataList(ea, count, itemsize=1):
    """Yield `count` integer items of `itemsize` bytes from `ea`."""
    getters = {
        1: idaapi.get_byte,
        2: idaapi.get_word,
        4: idaapi.get_dword,
        8: idaapi.get_qword,
    }
    if itemsize not in getters:
        raise ValueError("Invalid data size! Must be 1, 2, 4 or 8")
    getter = getters[itemsize]
    for index in range(count):
        yield getter(ea + index * itemsize)


def PutDataList(ea, datalist, itemsize=1):
    """Patch a list of integer items of `itemsize` bytes at `ea`."""
    if itemsize not in (1, 2, 4):
        raise ValueError("Invalid data size! Must be 1, 2 or 4")
    # Patch each item with the same little-endian layout as
    # ida_bytes.patch_word/patch_dword.
    import ida_bytes

    patcher = {
        1: ida_bytes.patch_byte,
        2: ida_bytes.patch_word,
        4: ida_bytes.patch_dword,
    }[itemsize]
    for index, value in enumerate(datalist):
        patcher(ea + index * itemsize, value)


def GetIdbDir():
    """Directory of the loaded database path, with a trailing
    separator (there is no separate .idb file in --python mode)."""
    import os

    path = idaapi.get_input_file_path()
    return (os.path.dirname(path) + os.sep) if path else ""


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "idautils.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
