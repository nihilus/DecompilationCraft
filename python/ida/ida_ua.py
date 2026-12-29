"""`ida_ua` shim: instruction decoding. See idaapi.py."""

import idaapi
from idaapi import BADADDR, insn_t, op_t

decode_insn = idaapi.decode_insn
print_insn_mnem = idaapi.print_insn_mnem
print_operand = idaapi.print_operand
get_op_type = idaapi.get_op_type
get_operand_value = idaapi.get_operand_value
get_item_size = idaapi.get_item_size

o_void = idaapi.o_void
o_reg = idaapi.o_reg
o_mem = idaapi.o_mem
o_phrase = idaapi.o_phrase
o_displ = idaapi.o_displ
o_imm = idaapi.o_imm
o_far = idaapi.o_far
o_near = idaapi.o_near


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_ua.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
