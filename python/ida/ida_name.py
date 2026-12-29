"""`ida_name` shim. See idaapi.py / docs/PYTHON_API.md."""

import idaapi

get_name = idaapi.get_name
get_ea_name = idaapi.get_ea_name
set_name = idaapi.set_name
loc_by_name = idaapi.loc_by_name
get_name_ea = idaapi.get_name_ea
get_name_ea_simple = idaapi.get_name_ea_simple


def get_name_base(ea):
    """Base name without demangling/suffix processing (same as
    get_name in this model)."""
    return get_name(ea)


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_name.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
