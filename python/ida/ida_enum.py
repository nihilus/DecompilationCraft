"""`ida_enum` shim: script-created enum types and constants.

Enums, members and their metadata live in the IDC host's retained
state for the current run (the database has no enum registry, so they
are not persisted by --save-project). Operations are backed by the
generic `idc` broker verb arms, so `idc.AddEnum`/`AddConstEx`/`GetEnum`
and `ida_enum` observe the same definitions within a run. Member
lookups use the host's synthetic stable constant ids.

`add_enum_member` returns 0 on success or one of the
`ENUM_MEMBER_ERROR_*` codes, matching IDAPython. Anything else in
`ida_enum` raises ``NotImplementedError`` naming the entry point.
"""

import dc_broker as _broker
from idaapi import BADADDR

BADENUM = BADADDR
DEFMASK = -1
MAX_ENUM_SERIAL = 256

# add_enum_member result codes (IDA enum.hpp).
ENUM_MEMBER_ERROR_NAME = 1
ENUM_MEMBER_ERROR_VALUE = 2
ENUM_MEMBER_ERROR_ENUM = 3
ENUM_MEMBER_ERROR_MASK = 4
ENUM_MEMBER_ERROR_ILLV = 5


def _idc(name, *args):
    return _broker.call_idc(name, *args)


def _bad(value):
    return BADADDR if value in (-1, None) else value


# ----------------------------------------------------------- enums

def add_enum(idx, name, flag=0):
    """Add an enum type; returns its id (stable for the run)."""
    return _bad(_idc("AddEnum", idx, name, flag))


def del_enum(enum_id):
    """Delete an enum type and its members (IDA returns None)."""
    _idc("del_enum", enum_id)


def get_enum(name):
    """Enum id for `name`, or BADENUM when absent."""
    return _bad(_idc("GetEnum", name))


def get_enum_qty():
    return _idc("get_enum_qty")


def get_enum_idx(enum_id):
    """0-based position of `enum_id` in creation order, or BADENUM."""
    return _bad(_idc("get_enum_idx", enum_id))


def get_enum_name(enum_id):
    return _idc("get_enum_name", enum_id)


def get_enum_name2(enum_id, flags=0):
    return _idc("get_enum_name", enum_id)


def set_enum_name(enum_id, name):
    return bool(_idc("set_enum_name", enum_id, name))


def get_enum_cmt(enum_id, repeatable=False):
    return _idc("get_enum_cmt", enum_id)


def set_enum_cmt(enum_id, cmt, repeatable=False):
    return bool(_idc("set_enum_cmt", enum_id, cmt))


def get_enum_size(enum_id):
    """Number of members in the enum (0 for an unknown id)."""
    value = _idc("get_enum_size", enum_id)
    return value if value >= 0 else 0


def get_enum_width(enum_id):
    return _idc("get_enum_width", enum_id)


def set_enum_width(enum_id, width):
    return bool(_idc("set_enum_width", enum_id, width))


def get_enum_flag(enum_id):
    return _idc("get_enum_flag", enum_id)


def set_enum_flag(enum_id, flag):
    return bool(_idc("set_enum_flag", enum_id, flag))


def is_bf(enum_id):
    return bool(_idc("is_bf", enum_id))


def set_enum_bf(enum_id, bf):
    return bool(_idc("SetEnumBf", enum_id, 1 if bf else 0))


# ----------------------------------------------------------- members

def add_enum_member(enum_id, name, value, bmask=DEFMASK):
    """Add a member; 0 on success, else an ENUM_MEMBER_ERROR_* code."""
    rc = _idc("add_enum_member", enum_id, name, value, bmask)
    if rc == 0:
        return 0
    if rc == -1:
        return ENUM_MEMBER_ERROR_ENUM
    if rc == -2:
        return ENUM_MEMBER_ERROR_NAME
    return rc


def del_enum_member(enum_id, value, serial=0, bmask=DEFMASK):
    return bool(_idc("del_enum_member", enum_id, value, serial, bmask))


def get_enum_member_by_name(name):
    """Member id for `name`, or BADADDR when absent."""
    return _bad(_idc("get_enum_member_by_name", name))


def get_enum_member_enum(member_id):
    """Owning enum id for `member_id`, or BADENUM when absent."""
    return _bad(_idc("get_enum_member_enum", member_id))


def get_enum_member(enum_id, value, serial=0, mask=DEFMASK):
    """Member id matching (`enum_id`, `value`, `mask`), or BADADDR."""
    return _bad(_idc("get_enum_member", enum_id, value, serial, mask))


def get_enum_member_name(member_id):
    return _idc("get_enum_member_name", member_id)


def set_enum_member_name(member_id, name):
    return bool(_idc("set_enum_member_name", member_id, name))


def get_enum_member_value(member_id):
    return _idc("get_enum_member_value", member_id)


def get_enum_member_bmask(member_id):
    return _idc("get_enum_member_bmask", member_id)


def get_enum_member_cmt(member_id, repeatable=False):
    return _idc("get_enum_member_cmt", member_id)


def set_enum_member_cmt(member_id, cmt, repeatable=False):
    return bool(_idc("set_enum_member_cmt", member_id, cmt))


def get_first_enum_member(enum_id, bmask=DEFMASK):
    """First member value (sorted by value) or BADADDR."""
    return _bad(_idc("get_first_enum_member", enum_id, bmask))


def get_last_enum_member(enum_id, bmask=DEFMASK):
    """Last member value (sorted by value) or BADADDR."""
    return _bad(_idc("get_last_enum_member", enum_id, bmask))


def get_next_enum_member(enum_id, value, bmask=DEFMASK):
    """Next member value after `value`, or BADADDR."""
    return _bad(_idc("get_next_enum_member", enum_id, value, bmask))


def get_prev_enum_member(enum_id, value, bmask=DEFMASK):
    """Previous member value before `value`, or BADADDR."""
    return _bad(_idc("get_prev_enum_member", enum_id, value, bmask))


# ----------------------------------------------------------- bitmask helpers

def get_first_bmask(enum_id):
    return _bad(_idc("get_first_bmask", enum_id))


def get_last_bmask(enum_id):
    return _bad(_idc("get_last_bmask", enum_id))


def get_next_bmask(enum_id, bmask):
    return _bad(_idc("get_next_bmask", enum_id, bmask))


def get_prev_bmask(enum_id, bmask):
    return _bad(_idc("get_prev_bmask", enum_id, bmask))


def get_bmask_name(enum_id, bmask):
    return _idc("get_bmask_name", enum_id, bmask)


def set_bmask_name(enum_id, bmask, name):
    return bool(_idc("set_bmask_name", enum_id, bmask, name))


def get_bmask_cmt(enum_id, bmask, repeatable=False):
    return _idc("get_bmask_cmt", enum_id, bmask)


def set_bmask_cmt(enum_id, bmask, cmt, repeatable=False):
    return bool(_idc("set_bmask_cmt", enum_id, bmask, cmt))


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_enum.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
