"""`ida_frame` shim: stack frames and stack variables are not
modelled by this database. Every known entry point raises
``NotImplementedError`` naming the function; any other attribute does
too via module ``__getattr__``.
"""


def _unsupported(name):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_frame.%s: stack frames/stack variables are not modelled "
            "by the DecompilationCraft Python bindings "
            "(see docs/PYTHON_API.md)" % name
        )

    func.__name__ = name
    return func


get_frame = _unsupported("get_frame")
get_frame_part = _unsupported("get_frame_part")
get_frame_size = _unsupported("get_frame_size")
get_frame_retsize = _unsupported("get_frame_retsize")
get_frame_args_size = _unsupported("get_frame_args_size")
get_spd = _unsupported("get_spd")
get_effective_spd = _unsupported("get_effective_spd")
get_sp_delta = _unsupported("get_sp_delta")
get_stkpnt = _unsupported("get_stkpnt")
get_min_spd_ea = _unsupported("get_min_spd_ea")
get_funcarg_offs = _unsupported("get_funcarg_offs")
is_funcarg_off = _unsupported("is_funcarg_off")
get_func_by_frame = _unsupported("get_func_by_frame")
build_stkvar_name = _unsupported("build_stkvar_name")
rename_frame_member = _unsupported("rename_frame_member")
delete_frame_member = _unsupported("delete_frame_member")
set_frame_size = _unsupported("set_frame_size")
set_frame_retsize = _unsupported("set_frame_retsize")


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_frame.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
