"""Re-export shim for the ``ghidra.program`` import path.

Upstream PyGhidra scripts import e.g.
``from ghidra.program.flatapi import FlatProgramAPI`` (PyGhidraBasics.py).
These modules re-export the flat ``ghidra`` package surface; there
is no second implementation behind them.
"""

from ..listing import (
    Address,
    AddressRange,
    AddressSetView,
    Function,
    FunctionManager,
    Instruction,
    Listing,
    Memory,
    MemoryBlock,
    MemorySpace,
    Program,
)

__all__ = [
    "Address",
    "AddressRange",
    "AddressSetView",
    "Function",
    "FunctionManager",
    "Instruction",
    "Listing",
    "Memory",
    "MemoryBlock",
    "MemorySpace",
    "Program",
]
