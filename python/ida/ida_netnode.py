"""`ida_netnode` shim: netnodes are not modelled by this database.

Known entry points (and the ``netnode`` class) raise
``NotImplementedError`` naming the function; any other attribute does
too via module ``__getattr__``.
"""

from idaapi import BADADDR

BADNODE = BADADDR


def _unsupported(name):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_netnode.%s: netnodes are not modelled by the "
            "DecompilationCraft Python bindings (see docs/PYTHON_API.md)"
            % name
        )

    func.__name__ = name
    return func


class netnode:
    """IDA's netnode wrapper; not backed by this database."""

    def __init__(self, *args, **kwargs):
        raise NotImplementedError(
            "ida_netnode.netnode: netnodes are not modelled by the "
            "DecompilationCraft Python bindings (see docs/PYTHON_API.md)"
        )


netnode_exist = _unsupported("netnode_exist")
netnode_create = _unsupported("netnode_create")
netnode_kill = _unsupported("netnode_kill")
netnode_altval = _unsupported("netnode_altval")
netnode_altset = _unsupported("netnode_altset")
netnode_altdel = _unsupported("netnode_altdel")
netnode_altval_idx8 = _unsupported("netnode_altval_idx8")
netnode_altset_idx8 = _unsupported("netnode_altset_idx8")
netnode_altdel_idx8 = _unsupported("netnode_altdel_idx8")
netnode_supval = _unsupported("netnode_supval")
netnode_supset = _unsupported("netnode_supset")
netnode_supdel = _unsupported("netnode_supdel")
netnode_supstr = _unsupported("netnode_supstr")
netnode_hashval = _unsupported("netnode_hashval")
netnode_hashset = _unsupported("netnode_hashset")
netnode_hashdel = _unsupported("netnode_hashdel")
netnode_hashstr = _unsupported("netnode_hashstr")
netnode_blobsize = _unsupported("netnode_blobsize")
netnode_getblob = _unsupported("netnode_getblob")
netnode_setblob = _unsupported("netnode_setblob")
netnode_delblob = _unsupported("netnode_delblob")
netnode_set = _unsupported("netnode_set")
netnode_delvalue = _unsupported("netnode_delvalue")
netnode_rename = _unsupported("netnode_rename")
netnode_get_name = _unsupported("netnode_get_name")
netnode_valstr = _unsupported("netnode_valstr")
netnode_start = _unsupported("netnode_start")
netnode_end = _unsupported("netnode_end")
netnode_index = _unsupported("netnode_index")
netnode_valobj = _unsupported("netnode_valobj")
netnode_new = _unsupported("netnode_new")


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_netnode.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
