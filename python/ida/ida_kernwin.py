"""`ida_kernwin` shim: output and (headless) dialogs.

There is no interactive screen in --python mode: dialog helpers
raise ``NotImplementedError`` except the explicitly documented
no-op wait-box helpers. See docs/PYTHON_API.md.
"""

import idaapi

msg = idaapi.msg
warning = idaapi.warning
info = idaapi.info
get_screen_ea = idaapi.get_screen_ea
screen_ea = idaapi.get_screen_ea


def jumpto(ea, op_num=-1, flags=0):
    raise NotImplementedError(
        "ida_kernwin.jumpto: there is no interactive screen in --python mode"
    )


def ask_yn(default_value, prompt):
    raise NotImplementedError(
        "ida_kernwin.ask_yn: interactive dialogs are not available "
        "in --python mode (legacy idc.AskYN returns its default)"
    )


def ask_str(default_value, prompt):
    raise NotImplementedError(
        "ida_kernwin.ask_str: interactive dialogs are not available "
        "in --python mode"
    )


def user_input(prompt, default=""):
    raise NotImplementedError(
        "ida_kernwin.user_input: interactive input is not available "
        "in --python mode (pass arguments after `--`)"
    )


def show_wait_box(text):
    """No-op headless wait box; returns True."""
    return True


def hide_wait_box():
    """No-op headless wait box."""
    return None


def replace_wait_box_text(text):
    """No-op headless wait box."""
    return None


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_kernwin.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
