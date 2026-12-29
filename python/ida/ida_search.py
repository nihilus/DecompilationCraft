"""`ida_search` shim. See idaapi.py."""

import idaapi

find_text = idaapi.find_text


def find_binary(start_ea, pattern, radix=16, flags=0):
    """Modern two-argument form: search from `start_ea` to the
    end of the database. See ida_bytes.find_binary."""
    return idaapi.find_binary(start_ea, idaapi.BADADDR, pattern, radix, flags)


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_search.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
