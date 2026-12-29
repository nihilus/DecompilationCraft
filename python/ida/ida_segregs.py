"""`ida_segregs` shim: segment registers and selectors are not
modelled by this database. Known entry points raise
``NotImplementedError`` naming the function.
"""


def _unsupported(name):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_segregs.%s: segment registers/selectors are not modelled "
            "by the DecompilationCraft Python bindings "
            "(see docs/PYTHON_API.md)" % name
        )

    func.__name__ = name
    return func


get_segreg = _unsupported("get_segreg")
set_segreg = _unsupported("set_segreg")
get_segreg_range = _unsupported("get_segreg_range")
get_sreg = _unsupported("get_sreg")
get_sreg_value = _unsupported("get_sreg_value")
set_sreg = _unsupported("set_sreg")
get_sreg_range = _unsupported("get_sreg_range")
set_sreg_at_next_code = _unsupported("set_sreg_at_next_code")
get_default_sreg_value = _unsupported("get_default_sreg_value")
set_default_sreg_value = _unsupported("set_default_sreg_value")
del_default_sreg_value = _unsupported("del_default_sreg_value")


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_segregs.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
