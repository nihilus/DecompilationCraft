"""`ida_bytes` shim: bytes, strings, search and item creation
validation. See idaapi.py / docs/PYTHON_API.md."""

import struct as _struct

import idaapi
from idaapi import BADADDR

get_byte = idaapi.get_byte
get_word = idaapi.get_word
get_dword = idaapi.get_dword
get_qword = idaapi.get_qword
get_bytes = idaapi.get_bytes
get_strlit_contents = idaapi.get_strlit_contents
patch_bytes = idaapi.patch_bytes
get_item_size = idaapi.get_item_size
get_flags = idaapi.get_flags
is_code = idaapi.is_code
is_data = idaapi.is_data
is_unknown = idaapi.is_unknown

# Modern IDAPython spellings for the wide byte getters.
get_wide_byte = idaapi.get_byte
get_wide_word = idaapi.get_word
get_wide_dword = idaapi.get_dword
get_wide_qword = idaapi.get_qword

# String types accepted (and ignored) by get_strlit_contents.
STRTYPE_C = 0
STRTYPE_PASCAL = 1
STRTYPE_UNICODE = 2

# find_binary flags (accepted, forward search only).
BINSEARCH_FORWARD = 0
BINSEARCH_BACKWARD = 1
BINSEARCH_NOBREAK = 2
BINSEARCH_NOSHOW = 4


def patch_byte(ea, value):
    return patch_bytes(ea, bytes([value & 0xFF]))


def patch_word(ea, value):
    return patch_bytes(ea, _struct.pack("<H", value & 0xFFFF))


def patch_dword(ea, value):
    return patch_bytes(ea, _struct.pack("<I", value & 0xFFFFFFFF))


def patch_qword(ea, value):
    return patch_bytes(ea, _struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))


def find_binary(start_ea, end_or_pattern, pattern=None, radix=16, flags=0):
    """Search bytes. Accepts both the legacy form
    ``find_binary(start, end, pattern, radix, flags)`` and the
    modern ``find_binary(start, pattern_bytes)`` form (end =
    BADADDR). Pattern is IDA text form or raw bytes; see
    :func:`idaapi.find_binary`."""
    if pattern is None:
        return idaapi.find_binary(start_ea, BADADDR, end_or_pattern, radix, flags)
    return idaapi.find_binary(start_ea, end_or_pattern, pattern, radix, flags)


def bin_search(start_ea, end_ea, pattern, mask=None, flags=0):
    """Position of `pattern` (bytes) in [start_ea, end_ea).

    `mask` (bytes, 0xFF = must match) restricts which bits are
    compared; when given it selects wildcard positions exactly,
    otherwise every byte must match. Returns BADADDR when absent.
    """
    if mask is not None:
        pieces = []
        for byte, keep in zip(bytes(pattern), bytes(mask)):
            if keep == 0xFF:
                pieces.append("%02X" % byte)
            elif keep == 0x00:
                pieces.append("??")
            elif keep == 0x0F:
                pieces.append("?%X" % (byte & 0x0F))
            elif keep == 0xF0:
                pieces.append("%X?" % (byte >> 4))
            else:
                raise NotImplementedError(
                    "ida_bytes.bin_search: arbitrary bit masks are not "
                    "supported (use 0xFF/0x00/0x0F/0xF0 mask bytes)"
                )
        pattern = " ".join(pieces)
    return idaapi.find_binary(start_ea, end_ea, pattern, 16, flags)


def make_byte(ea):
    """Validation only (host IDC semantics): True when `ea` lies
    in a segment. Segment bytes are not changed."""
    import dc_broker as broker

    return bool(broker.call_idc("MakeByte", ea))


def make_str(ea, end=BADADDR):
    import dc_broker as broker

    return bool(broker.call_idc("MakeStr", ea, -1 if end == BADADDR else end))


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_bytes.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
