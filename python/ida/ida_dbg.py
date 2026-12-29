"""`ida_dbg` shim: there is no debugger session in --python mode.

Known debugger entry points raise ``NotImplementedError`` naming the
function; any other attribute does too via module ``__getattr__``.
"""


def _unsupported(name):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_dbg.%s: there is no debugger session by default in "
            "--python mode (see docs/PYTHON_API.md)" % name
        )

    func.__name__ = name
    return func


get_process_state = _unsupported("get_process_state")
get_reg_val = _unsupported("get_reg_val")
set_reg_val = _unsupported("set_reg_val")
get_bpt_qty = _unsupported("get_bpt_qty")
get_bpt = _unsupported("get_bpt")
get_bpt_ea = _unsupported("get_bpt_ea")
add_bpt = _unsupported("add_bpt")
del_bpt = _unsupported("del_bpt")
enable_bpt = _unsupported("enable_bpt")
check_bpt = _unsupported("check_bpt")
getn_bpt = _unsupported("getn_bpt")
update_bpt = _unsupported("update_bpt")
continue_process = _unsupported("continue_process")
suspend_process = _unsupported("suspend_process")
step_into = _unsupported("step_into")
step_over = _unsupported("step_over")
step_until_ret = _unsupported("step_until_ret")
attach_process = _unsupported("attach_process")
detach_process = _unsupported("detach_process")
start_process = _unsupported("start_process")
exit_process = _unsupported("exit_process")
read_dbg_memory = _unsupported("read_dbg_memory")
write_dbg_memory = _unsupported("write_dbg_memory")
wait_for_next_event = _unsupported("wait_for_next_event")
run_to = _unsupported("run_to")
get_dbg_byte = _unsupported("get_dbg_byte")
dbg = _unsupported("dbg")
is_debugger_on = _unsupported("is_debugger_on")
is_debugger_memory = _unsupported("is_debugger_memory")
is_debugger_busy = _unsupported("is_debugger_busy")
invalidate_dbgmem_contents = _unsupported("invalidate_dbgmem_contents")
invalidate_dbgmem_config = _unsupported("invalidate_dbgmem_config")
under_debugger = _unsupported("under_debugger")
dbg_appcall = _unsupported("dbg_appcall")
request_step_into = _unsupported("request_step_into")
request_step_over = _unsupported("request_step_over")
request_run_to = _unsupported("request_run_to")
request_continue_process = _unsupported("request_continue_process")
request_suspend_process = _unsupported("request_suspend_process")
request_exit_process = _unsupported("request_exit_process")
request_detach_process = _unsupported("request_detach_process")


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_dbg.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
