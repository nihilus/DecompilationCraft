"""`ida_entry` shim: entry points and imports.

Entries are the database entry point (when set) followed by
imports with known addresses, in loader order. Ordinals here
are 1-based (host order); idautils.Entries() enumerates
0-based indexes over the same list.
"""

import dc_broker as _broker
from idaapi import BADADDR


def _entries():
    return _broker.call("entry_points")


def get_entry_qty():
    return len(_entries())


def get_entry_ordinal(index):
    """Address of the entry at 1-based `index`, or BADADDR."""
    entries = _entries()
    if 1 <= index <= len(entries):
        return entries[index - 1]["ea"]
    return BADADDR


def get_entry_name(index_or_ea):
    """Name by 1-based ordinal, or by address when the argument
    matches an entry address (ordinal wins on ambiguity)."""
    entries = _entries()
    if 1 <= index_or_ea <= len(entries):
        return entries[index_or_ea - 1]["name"]
    for item in entries:
        if item["ea"] == index_or_ea:
            return item["name"]
    return ""


def get_entry(index_or_ea):
    """(ea, name) by 1-based ordinal or address, (BADADDR, "") when absent."""
    entries = _entries()
    if 1 <= index_or_ea <= len(entries):
        item = entries[index_or_ea - 1]
        return item["ea"], item["name"]
    for item in entries:
        if item["ea"] == index_or_ea:
            return item["ea"], item["name"]
    return BADADDR, ""


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_entry.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
