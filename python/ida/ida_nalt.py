"""`ida_nalt` shim: input file identity and imports.

Imports come from the host's flat `db.imports` list (the broker
`imports` verb: `{ea, name}` per entry). Import *modules* are not
modelled, so the subset below synthesises exactly one unnamed
module (index 0, name `""`) when the list is non-empty, and none
when it is empty:

- `get_import_module_qty()` -> 1 if any imports exist, else 0
- `get_import_module_name(0)` -> `""`; other indexes -> `None`
- `enum_import_names(0, callback)` calls
  `callback(module_name, ordinal, ea, name)` per entry in list
  order (ordinal is 1-based; `ea` is `BADADDR` when the import has
  no address) and stops when the callback returns `False`
  (`None`/`True` continue). Returns `True` for module 0, `False`
  for any other index.

See docs/PYTHON_API.md.
"""

import dc_broker as _broker
import idaapi

get_input_file_path = idaapi.get_input_file_path
get_root_filename = idaapi.get_root_filename
retrieve_input_file_path = idaapi.get_input_file_path

_imports_cache = None


def _imports():
    global _imports_cache
    if _imports_cache is None:
        _imports_cache = _broker.call("imports")
    return _imports_cache


def get_import_module_qty():
    """1 when the flat import list is non-empty, else 0 (one
    synthesised unnamed module; see module docstring)."""
    return 1 if _imports() else 0


def get_import_module_name(index):
    """`""` for the single synthesised module, `None` otherwise."""
    if index == 0 and _imports():
        return ""
    return None


def enum_import_names(index, callback):
    """Call `callback(module_name, ordinal, ea, name)` per import,
    stopping when it returns `False`. `False` (and no calls) for
    any module index other than 0."""
    if index != 0:
        return False
    entries = _imports()
    if not entries:
        return False
    for position, entry in enumerate(entries):
        ea = entry.get("ea")
        result = callback(
            "",
            position + 1,
            idaapi.BADADDR if ea is None else ea,
            entry.get("name", ""),
        )
        if result is False:
            break
    return True


def get_imported_name(ea, ordinal=None):
    """Imported name at `ea`, or `None` when no import is there.
    `ordinal` is accepted for IDA signature compatibility and
    ignored (imports are a flat list; see module docstring)."""
    for entry in _imports():
        if entry.get("ea") == ea:
            return entry.get("name", "")
    return None


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_nalt.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
