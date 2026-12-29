"""`ida_xref` shim. See idaapi.py / docs/PYTHON_API.md."""

import idaapi

get_first_cref_from = idaapi.get_first_cref_from
get_next_cref_from = idaapi.get_next_cref_from
get_first_cref_to = idaapi.get_first_cref_to
get_next_cref_to = idaapi.get_next_cref_to
get_first_dref_from = idaapi.get_first_dref_from
get_next_dref_from = idaapi.get_next_dref_from
get_first_dref_to = idaapi.get_first_dref_to
get_next_dref_to = idaapi.get_next_dref_to
add_cref = idaapi.add_cref
del_cref = idaapi.del_cref

dr_O = idaapi.dr_O
dr_W = idaapi.dr_W
dr_R = idaapi.dr_R
dr_T = idaapi.dr_T
dr_S = idaapi.dr_S
fl_CF = idaapi.fl_CF
fl_CN = idaapi.fl_CN
fl_JF = idaapi.fl_JF
fl_JN = idaapi.fl_JN
fl_F = idaapi.fl_F
fl_I = idaapi.fl_I


def decode_predefined_insn(ea):
    raise NotImplementedError(
        "ida_xref.decode_predefined_insn: predefined operand "
        "decoding is not supported (use ida_ua.decode_insn)"
    )


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_xref.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
