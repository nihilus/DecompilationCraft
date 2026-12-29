"""`ida_lines` shim: disassembly text. See idaapi.py."""

import re

import idaapi

generate_disasm_line = idaapi.generate_disasm_line
get_disasm = idaapi.get_disasm


def tag_remove(text):
    """Strip IDA colour tags (\\x01<colour>\\x02 sequences)."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "replace")
    return re.sub("\x01[^\x02]*\x02", "", str(text))


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_lines.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
