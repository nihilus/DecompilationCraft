"""`ida_ida` shim: inf attributes. See idaapi.py.

Only INF_MIN_EA / INF_MAX_EA / INF_ENTRYPOINT (/ INF_START_EA as
an alias of the entry point) are modelled; other attributes
resolve to 0 through the host, exactly as in --idc mode.
"""

import idaapi

INF_MIN_EA = idaapi.INF_MIN_EA
INF_MAX_EA = idaapi.INF_MAX_EA
INF_ENTRYPOINT = idaapi.INF_ENTRYPOINT
INF_START_EA = idaapi.INF_START_EA

get_inf_attr = idaapi.get_inf_attr
inf_get_min_ea = idaapi.inf_get_min_ea
inf_get_max_ea = idaapi.inf_get_max_ea
inf_get_entry_point = idaapi.inf_get_entry_point


def inf_get_start_ea():
    return idaapi.inf_get_entry_point()


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_ida.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
