"""`ida_auto` shim: there is no auto-analysis queue.

The database is loaded synchronously before a ``--python`` script
runs and no re-analysis engine is exposed, so every known entry point
raises ``NotImplementedError`` naming the function.
"""


def _unsupported(name):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_auto.%s: there is no auto-analysis queue or re-analysis "
            "engine in --python mode (see docs/PYTHON_API.md)" % name
        )

    func.__name__ = name
    return func


auto_wait = _unsupported("auto_wait")
auto_wait_range = _unsupported("auto_wait_range")
auto_mark_range = _unsupported("auto_mark_range")
auto_mark = _unsupported("auto_mark")
auto_mark_bf = _unsupported("auto_mark_bf")
auto_unmark = _unsupported("auto_unmark")
auto_cancel = _unsupported("auto_cancel")
auto_is_queued = _unsupported("auto_is_queued")
auto_queued = _unsupported("auto_queued")
auto_recreate_insn = _unsupported("auto_recreate_insn")
auto_make_code = _unsupported("auto_make_code")
auto_make_proc = _unsupported("auto_make_proc")
auto_apply_tail = _unsupported("auto_apply_tail")
auto_disable = _unsupported("auto_disable")
auto_enable = _unsupported("auto_enable")
auto_state = _unsupported("auto_state")
show_auto = _unsupported("show_auto")
enable_auto = _unsupported("enable_auto")
get_auto_state = _unsupported("get_auto_state")


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_auto.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
