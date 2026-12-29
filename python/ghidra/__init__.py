"""Ghidra-style Python API over the DecompilationCraft broker.

This is the PyGhidra/GhidraScript shape scripts expect — an
injected ``currentProgram``, ``program.getFunctionManager()``,
``DecompInterface`` decompilation, flat listing access — backed by
the same ``--python`` broker as the IDA shims (``dc_broker``,
verbs ``info``/``list_functions``/``decompile``/...). There is no
JVM and no Ghidra Project: the Rust host loads one database
before the script starts, so :func:`openProgram` validates its
path against that already-loaded file instead of opening a new
one (one database per process; see docs/GHIDRA_API.md).

Importing this package performs no broker call, so
``from ghidra import currentProgram`` works in plain ``python3``
for tools/inspection; any actual query outside
``decompilation-craft --python`` raises the broker's
``RuntimeError`` naming the required mode.

    decompilation-craft --python SCRIPT.py --file examples/wasm/add.wasm
"""

import os as _os

from .decompiler import DecompInterface, DecompileResults, DecompiledFunction
from .flatapi import FlatProgramAPI
from .listing import (
    Address,
    AddressRange,
    AddressSetView,
    DataType,
    DataTypeManager,
    ExternalLocation,
    ExternalManager,
    Function,
    FunctionManager,
    Instruction,
    Listing,
    Memory,
    MemoryBlock,
    MemorySpace,
    Parameter,
    Program,
    Reference,
    ReferenceManager,
    Symbol,
    SymbolTable,
    Variable,
)
from .script import GhidraScript
from .taskmonitor import CancelledError, TaskMonitor
from .taskmonitor import transaction as _transaction_cm

__all__ = [
    "Address",
    "AddressRange",
    "AddressSetView",
    "CancelledError",
    "DataType",
    "DataTypeManager",
    "DecompInterface",
    "DecompileResults",
    "DecompiledFunction",
    "ExternalLocation",
    "ExternalManager",
    "FlatProgramAPI",
    "Function",
    "FunctionManager",
    "GhidraScript",
    "Instruction",
    "Listing",
    "Memory",
    "MemoryBlock",
    "MemorySpace",
    "Parameter",
    "Program",
    "Reference",
    "ReferenceManager",
    "Symbol",
    "SymbolTable",
    "TaskMonitor",
    "Variable",
    "analyze",
    "closeProgram",
    "currentProgram",
    "openProgram",
    "open_program",
    "task_monitor",
    "transaction",
]

# Singleton backing the PyGhidra-style injected global. Construction
# makes no broker call (info is fetched lazily by Program).
currentProgram = Program()

_current = currentProgram


def _same_path(a, b):
    if not a or not b:
        return True
    return _os.path.abspath(str(a)) == _os.path.abspath(str(b))


def openProgram(path=None, call=None, info=None):
    """Return the Program for the database the host already loaded.

    `path`, when given, must name that same file: the host loads
    exactly one database per process (``--file`` at startup), so a
    different path cannot be opened here. Pass ``call``/``info``
    only to inject a stub transport (tests), never in a script run
    under the real broker.
    """
    global _current
    if call is not None or info is not None:
        program = Program(call=call, info=info)
        if path is not None and info is not None:
            loaded = info.get("input_path", "")
            if loaded and not _same_path(path, loaded):
                raise RuntimeError(
                    "ghidra.openProgram: %r is not the loaded file %r; "
                    "the host loads one database per process -- start it "
                    "as `decompilation-craft --python SCRIPT --file %s`"
                    % (path, loaded, path)
                )
        _current = program
        return program
    # Real broker: reuse the singleton so `currentProgram` identity
    # holds, after checking the requested path against the loaded DB.
    if path is not None:
        loaded = _current._info_dict().get("input_path", "")
        if loaded and not _same_path(path, loaded):
            raise RuntimeError(
                "ghidra.openProgram: %r is not the loaded file %r; "
                "the host loads one database per process -- start it "
                "as `decompilation-craft --python SCRIPT --file %s` "
                "(no Ghidra Project/openProgram-by-path exists here)"
                % (path, loaded, path)
            )
    return _current


open_program = openProgram


def closeProgram(program=None):
    """No-op counterpart to openProgram (host owns the DB lifetime)."""
    return None


def analyze(program=None):
    """No-op: the host loader has already analysed the database
    before the script runs. Returns an empty log string, like
    ``pyghidra.analyze`` reports analysis having happened."""
    return ""


def task_monitor(timeout_seconds=None):
    """PyGhidra ``task_monitor(timeout)`` spelling: a cooperative
    :class:`TaskMonitor` whose deadline (when given) flips
    ``isCancelled()`` once it passes."""
    return TaskMonitor(timeout_seconds)


def transaction(program_or_description=None, description=""):
    """PyGhidra ``transaction(program, "msg")`` spelling.

    ``transaction(program, description)`` wraps that program;
    ``transaction("msg")`` (or no argument) wraps
    ``currentProgram``. Honest no-op semantics (see
    ``taskmonitor.transaction``): broker mutations are immediate,
    so rollback cannot undo them.
    """
    program = program_or_description
    if program is None or isinstance(program, str):
        if isinstance(program, str) and not description:
            description = program
        program = _current
    return _transaction_cm(program, description)


def __getattr__(name):
    raise NotImplementedError(
        "ghidra.%s is not implemented by the DecompilationCraft "
        "Ghidra shim (see docs/GHIDRA_API.md; implemented surface: "
        "currentProgram/openProgram, Program, FunctionManager, "
        "Listing, Memory, SymbolTable, ReferenceManager, "
        "ExternalManager, DataTypeManager, Address/AddressSetView, "
        "DecompInterface, FlatProgramAPI, GhidraScript, TaskMonitor, "
        "transaction)"
        % name
    )
