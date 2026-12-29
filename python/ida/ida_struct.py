"""`ida_struct` shim: local struct definitions.

Delegates to the IDC host operations, which store definitions in
`db.local_types` (visible to --save-project output). Limits
(see docs/PYTHON_API.md): member comments are kept host-side
only (not persisted by --save-project); struct ids are
`local_types` index + 1 at call time, with the host's id/member
registries retained across broker calls within one run.
"""

import dc_broker as _broker
import idaapi
from idaapi import BADADDR

# Member type flags (DT_TYPE nibble), as understood by the host.
FF_BYTE = 0x00000000
FF_WORD = 0x10000000
FF_DWORD = 0x20000000
FF_QWORD = 0x30000000
FF_TBYTE = 0x40000000
FF_STRLIT = 0x50000000
FF_STRUCT = 0x60000000
FF_OWORD = 0x70000000
FF_FLOAT = 0x80000000
FF_DOUBLE = 0x90000000
FF_YWORD = 0xE0000000
FF_ZWORD = 0xF0000000


def _idc(name, *args):
    return _broker.call_idc(name, *args)


def _bad(value):
    return BADADDR if value in (-1, None) else value


def get_struc_id(name):
    return _idc("GetStrucId", name)


def add_struc(name):
    return _bad(_idc("AddStruc", name))


def del_struc(sid):
    return bool(_idc("DelStruc", sid))


def set_struc_name(sid, name):
    return bool(_idc("SetStrucName", sid, name))


def get_struc_size(sid):
    return _idc("GetStrucSize", sid)


def get_struc_name(sid):
    for item in _broker.call("structs"):
        if item["id"] == sid:
            return item["name"]
    return ""


def add_struc_member(sid, member_name, offset, flags=0, tid=-1, nbytes=0):
    """Returns 0 on success, -1 unknown struct/bad offset, -2 a
    member already exists at `offset` (host semantics)."""
    return _idc("AddStrucMember", sid, member_name, offset, flags, tid, nbytes)


def del_struc_member(sid, offset):
    return _idc("DelStrucMember", sid, offset)


def get_member_name(sid, offset):
    return _idc("GetStrucMemberName", sid, offset)


def get_first_member(sid):
    return _bad(_idc("GetStrucFirstOffset", sid))


def get_next_member(sid, current_offset):
    return _bad(_idc("GetStrucNextOffset", sid, current_offset))


def set_member_name(sid, offset, name):
    return bool(_idc("SetMemberName", sid, offset, name))


def get_member_size(sid, offset):
    return _idc("GetStrucMemberSize", sid, offset)


def get_struc_member_offset(sid, member_name_or_index):
    return _idc("GetStrucMemberOffset", sid, member_name_or_index)


def set_member_comment(sid, offset, comment):
    # Stored host-side (LocalType has no comment slot), retained
    # across broker calls within one run; True when the member
    # exists, as in the IDC host.
    return bool(_idc("SetMemberComment", sid, offset, comment))


def get_member_comment(sid, offset):
    return _idc("GetMemberComment", sid, offset)


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_struct.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
