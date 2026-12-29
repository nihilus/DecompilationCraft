"""Legacy `idc` Python module shim (see idaapi.py).

Mirrors the old IDAPython `idc` module: CamelCase IDC names
delegating to the idaapi surface. Headless dialog helpers return
their IDC defaults (the first/default argument), matching the
`--idc` host. Unsupported names raise ``NotImplementedError``
naming the `idc.` entry point.
"""

import dc_broker as _broker
import idaapi
from idaapi import BADADDR

INF_MIN_EA = idaapi.INF_MIN_EA
INF_MAX_EA = idaapi.INF_MAX_EA
INF_ENTRYPOINT = idaapi.INF_ENTRYPOINT
INF_START_EA = idaapi.INF_START_EA


def _not_supported(name):
    raise NotImplementedError(
        "idc.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )


def _bad(value):
    return BADADDR if value in (-1, None) else value


def _idc(name, *args):
    return _broker.call_idc(name, *args)


def GetFunctionName(ea):
    return idaapi.get_func_name(ea)


def GetFunctionStart(ea):
    func = idaapi.get_func(ea)
    return func.start_ea if func else BADADDR


LocByName = idaapi.loc_by_name
GetName = idaapi.get_name
MakeName = idaapi.set_name
MakeNameEx = idaapi.set_name


def MinEA():
    return idaapi.get_min_ea()


def MaxEA():
    return idaapi.get_max_ea()


def EntryPoint():
    return idaapi.get_entry_point()


def NextHead(ea, max_ea=BADADDR):
    return idaapi.next_head(ea, max_ea)


def PrevHead(ea, min_ea=0):
    return idaapi.prev_head(ea, min_ea)


NextItem = idaapi.next_item
PrevItem = idaapi.prev_item


def GetItemSize(ea):
    return idaapi.get_item_size(ea)


ItemSize = GetItemSize


def GetDisasm(ea):
    return idaapi.generate_disasm_line(ea)


def GetMnem(ea):
    return idaapi.print_insn_mnem(ea)


def PrintInsnMnem(ea):
    return idaapi.print_insn_mnem(ea)


def GetOpnd(ea, n):
    return idaapi.print_operand(ea, n)


def PrintOperand(ea, n):
    return idaapi.print_operand(ea, n)


def GetOperandValue(ea, n):
    return idaapi.get_operand_value(ea, n)


def GetOpType(ea, n):
    return idaapi.get_op_type(ea, n)


def GetByte(ea):
    return idaapi.get_byte(ea)


Byte = GetByte


def GetWord(ea):
    return idaapi.get_word(ea)


Word = GetWord


def GetDword(ea):
    return idaapi.get_dword(ea)


Dword = GetDword


def GetQword(ea):
    return idaapi.get_qword(ea)


Qword = GetQword


def GetString(ea):
    contents = idaapi.get_strlit_contents(ea)
    return contents.decode("utf-8", "replace") if contents else ""


def SegName(ea):
    return idaapi.get_segm_name(ea)


def SegStart(ea):
    return idaapi.get_segm_start(ea)


def SegEnd(ea):
    return idaapi.get_segm_end(ea)


def FirstSeg():
    return idaapi.get_first_seg()


def NextSeg(ea):
    return idaapi.get_next_seg(ea)


def GetComment(ea, repeatable=False):
    return idaapi.get_cmt(ea, repeatable)


def SetComment(ea, comment, repeatable=False):
    return idaapi.set_cmt(ea, comment, repeatable)


MakeComm = SetComment


def FindBinary(start_ea, end_ea, pattern, radix=16, flags=0):
    return idaapi.find_binary(start_ea, end_ea, pattern, radix, flags)


def FindText(start_ea, y, x, needle, flags=0):
    return idaapi.find_text(start_ea, y, x, needle, flags)


def FindFuncEnd(ea):
    return idaapi.find_func_end(ea)


def NextFunction(ea):
    return idaapi.get_next_func(ea)


def PrevFunction(ea):
    return idaapi.get_prev_func(ea)


def ScreenEA():
    return idaapi.get_screen_ea()


def Demangle(name, flags=0):
    return idaapi._idc("Demangle", name, flags)


def GetLongPrm(attr):
    return idaapi.get_inf_attr(attr)


GetShortPrm = GetLongPrm


def Batch(flags):
    return idaapi.batch(flags)


def AskYN(default_value, prompt=""):
    # Headless default, as in the IDC host.
    return int(default_value)


def AskYesNo(default_value, prompt=""):
    return AskYN(default_value, prompt)


def AskAddr(default_value, prompt=""):
    return int(default_value)


def AskLong(default_value, prompt=""):
    return int(default_value)


def AskStr(default_value, prompt=""):
    return default_value


def AskFile(default_value, prompt=""):
    return ""


def msg(*args):
    return idaapi.msg(*args)


Message = msg


def Warning(text):
    idaapi.warning(str(text))


def printf(fmt, *args):
    idaapi.msg(fmt % args if args else fmt)


def sprintf(fmt, *args):
    return fmt % args if args else fmt


def exit(code=0):
    raise SystemExit(code)


Quit = exit


# ------------------------------------------------ enums and constants

def AddEnum(idx, name, flags=0):
    return _bad(_idc("AddEnum", idx, name, flags))


def GetEnum(name):
    return _bad(_idc("GetEnum", name))


def GetEnumName(enum_id):
    return _idc("get_enum_name", enum_id)


def AddConstEx(enum_id, name, value, bmask=-1):
    rc = _idc("add_enum_member", enum_id, name, value, bmask)
    return 1 if rc == 0 else -1


def SetEnumBf(enum_id, bf):
    return int(bool(_idc("SetEnumBf", enum_id, bf)))


def GetConstByName(name):
    const_id = _idc("get_enum_member_by_name", name)
    if const_id in (-1, None):
        return -1
    return _idc("get_enum_member_value", const_id)


def GetConstName(const_id):
    return _idc("get_enum_member_name", const_id)


def GetConstValue(const_id):
    return _idc("get_enum_member_value", const_id)


# ------------------------------------------------ breakpoints/bookmarks

def AddBpt(ea):
    return _idc("AddBpt", ea)


def DelBpt(ea):
    return _idc("DelBpt", ea)


def GetBptQty():
    return _idc("GetBptQty")


def GetBptEA(index):
    return _bad(_idc("GetBptEA", index))


def ToggleBookmark(ea):
    return _idc("ToggleBookmark", ea)


def GetBookmarkQty():
    return _idc("GetBookmarkQty")


def GetBookmarkEA(index):
    return _bad(_idc("GetBookmarkEA", index))


# ------------------------------------------------ flags and functions

def GetFlags(ea):
    return _idc("get_flags", ea)


get_flags = GetFlags


def FirstFunction():
    return _bad(_idc("get_first_func"))


# ------------------------------------------------ structures

def GetStrucId(name):
    return _bad(_idc("GetStrucId", name))


def AddStruc(name):
    return _bad(_idc("AddStruc", name))


def GetStrucName(sid):
    return _idc("get_struc_name", sid)


def GetStrucSize(sid):
    return _idc("GetStrucSize", sid)


def DelStruc(sid):
    return bool(_idc("DelStruc", sid))


def SetStrucName(sid, name):
    return bool(_idc("SetStrucName", sid, name))


def AddStrucMember(sid, name, offset, flags=0, tid=-1, nbytes=0):
    return _idc("AddStrucMember", sid, name, offset, flags, tid, nbytes)


def DelStrucMember(sid, offset):
    return _idc("DelStrucMember", sid, offset)


def GetMemberName(sid, offset):
    return _idc("GetMemberName", sid, offset)


def GetMemberSize(sid, offset):
    return _idc("GetMemberSize", sid, offset)


def SetMemberName(sid, offset, name):
    return _idc("SetMemberName", sid, offset, name) == 1


def GetMemberComment(sid, offset):
    return _idc("GetMemberComment", sid, offset)


def SetMemberComment(sid, offset, comment):
    return _idc("SetMemberComment", sid, offset, comment) == 1


# ------------------------------------------------ item editing

def MakeByte(ea):
    return _idc("MakeByte", ea)


def MakeWord(ea):
    return _idc("MakeWord", ea)


def MakeDword(ea):
    return _idc("MakeDword", ea)


def MakeQword(ea):
    return _idc("MakeQword", ea)


def MakeArray(ea, length):
    return _idc("MakeArray", ea, length)


def MakeStr(ea, end=BADADDR):
    return _idc("MakeStr", ea, -1 if end in (BADADDR, None) else end)


def MakeData(ea, type=0, size=0):
    return _idc("MakeData", ea, type, size)


def DelItems(ea):
    return _idc("DelItems", ea)


def PatchByte(ea, value):
    return _idc("PatchByte", ea, value)


def PatchWord(ea, value):
    return _idc("PatchWord", ea, value)


def PatchDword(ea, value):
    return _idc("PatchDword", ea, value)


def PatchQword(ea, value):
    return _idc("PatchQword", ea, value)


# ------------------------------------------------ loader paths

def get_input_file_path():
    return idaapi.get_input_file_path()


def get_root_filename():
    return idaapi.get_root_filename()


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    # Fall back to an exactly-named idaapi entry point, then fail loud.
    try:
        return getattr(idaapi, name)
    except NotImplementedError:
        pass
    _not_supported(name)
