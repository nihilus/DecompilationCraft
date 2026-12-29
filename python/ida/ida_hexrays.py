"""`ida_hexrays` shim: decompile to pseudocode text.

``decompile(ea)`` returns a ``cfunc_t`` which is a ``str``
subclass holding the pseudocode, so both ``str(...)`` and direct
string use work. Raises :class:`DecompilationFailure` when no
function contains the address (or the backend is unknown).
"""

import dc_broker as _broker


class DecompilationFailure(Exception):
    """Raised by decompile() when no pseudocode is available."""


class cfunc_t(str):
    """Pseudocode text (a str) with the function address attached."""

    def __new__(cls, text, func_ea=None):
        obj = str.__new__(cls, text)
        obj.func_ea = func_ea
        obj.ea = func_ea
        return obj


def decompile(func_ea, flags=0, backend="hexrays"):
    """Decompile the function containing `func_ea` to text.

    `flags` is accepted and ignored. `backend` selects the
    decompiler backend id (default "hexrays"); this is a
    DecompilationCraft extension, IDA has no such argument.
    """
    ea = func_ea.start_ea if hasattr(func_ea, "start_ea") else func_ea
    try:
        text = _broker.call("decompile", ea, backend)
    except NotImplementedError:
        raise
    except Exception as exc:
        raise DecompilationFailure(str(exc)) from exc
    return cfunc_t(str(text), ea)


# IDA also exposes this spelling in some versions.
decompile_func = decompile


def init_hexrays_plugin():
    """The decompiler is always available here; returns True."""
    return True


def mark_cfunc_dirty(ea):
    raise NotImplementedError(
        "ida_hexrays.mark_cfunc_dirty: pseudocode is regenerated "
        "from the database on every decompile() call"
    )


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_hexrays.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
