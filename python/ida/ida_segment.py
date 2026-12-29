"""`ida_segment` shim. See idaapi.py / docs/PYTHON_API.md."""

import idaapi
from idaapi import segment_t

get_segment = idaapi.get_segment
get_segm_by_name = idaapi.get_segm_by_name
get_segm_name = idaapi.get_segm_name
get_segment_name = idaapi.get_segm_name
get_first_seg = idaapi.get_first_seg
get_next_seg = idaapi.get_next_seg
get_segm_start = idaapi.get_segm_start
get_segm_end = idaapi.get_segm_end
get_segm_qty = idaapi.get_segm_qty
get_segm_by_sel = idaapi.get_segm_by_sel
set_segm_name = idaapi.set_segm_name
set_segment_name = idaapi.set_segm_name
add_segm = idaapi.add_segm
add_segment = idaapi.add_segm

SEGPERM_READ = idaapi.SEGPERM_READ
SEGPERM_WRITE = idaapi.SEGPERM_WRITE
SEGPERM_EXEC = idaapi.SEGPERM_EXEC
SEGPERM_FULL = idaapi.SEGPERM_FULL


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_segment.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
