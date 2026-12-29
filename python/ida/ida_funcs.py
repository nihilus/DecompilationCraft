"""`ida_funcs` shim. See idaapi.py / docs/PYTHON_API.md."""

import idaapi
from idaapi import BADADDR, func_t

get_func = idaapi.get_func
get_func_name = idaapi.get_func_name
get_first_func = idaapi.get_first_func
get_next_func = idaapi.get_next_func
get_prev_func = idaapi.get_prev_func
find_func_end = idaapi.find_func_end
get_func_flags = idaapi.get_func_flags
add_func = idaapi.add_func
create_func = idaapi.create_func
del_func = idaapi.del_func


def get_func_start(ea):
    func = get_func(ea)
    return func.start_ea if func else BADADDR


def get_func_end(ea):
    func = get_func(ea)
    return func.end_ea if func else BADADDR


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_funcs.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
