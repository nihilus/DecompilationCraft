"""`ida_offset` shim: offsets and offset flags are not modelled by
this database. Known entry points raise ``NotImplementedError``
naming the function.
"""


def _unsupported(name):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_offset.%s: offsets/offset flags are not modelled by the "
            "DecompilationCraft Python bindings (see docs/PYTHON_API.md)"
            % name
        )

    func.__name__ = name
    return func


get_offset = _unsupported("get_offset")
get_offset_flag = _unsupported("get_offset_flag")
get_offset_flag_ea = _unsupported("get_offset_flag_ea")
get_offsets = _unsupported("get_offsets")
get_default_offset = _unsupported("get_default_offset")
get_default_offset_flag = _unsupported("get_default_offset_flag")
add_offset = _unsupported("add_offset")
add_offsets = _unsupported("add_offsets")
del_offset = _unsupported("del_offset")
del_offsets = _unsupported("del_offsets")
set_offset_flag = _unsupported("set_offset_flag")
op_offset = _unsupported("op_offset")
op_offset_ex = _unsupported("op_offset_ex")


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_offset.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
