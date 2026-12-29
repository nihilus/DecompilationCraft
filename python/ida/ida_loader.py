"""`ida_loader` shim: input-file path only.

The broker `info` verb exposes the loaded database's path (`db.path`)
as `input_path`. Only `PATH_TYPE_CMD` (the command-line input file)
can be answered honestly; `PATH_TYPE_IDB`/`PATH_TYPE_ID0` have no
.idb/.id0 files in this model and raise ``NotImplementedError``. The
rest of the loader surface (loading files, plugins, database flags)
raises ``NotImplementedError`` naming the entry point.
"""

import idaapi

PATH_TYPE_CMD = 0
PATH_TYPE_IDB = 1
PATH_TYPE_ID0 = 2

get_input_file_path = idaapi.get_input_file_path
retrieve_input_file_path = idaapi.get_input_file_path
get_root_filename = idaapi.get_root_filename


def _unsupported(name, reason):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_loader.%s: %s (see docs/PYTHON_API.md)" % (name, reason)
        )

    func.__name__ = name
    return func


def get_path(pt):
    if pt == PATH_TYPE_CMD:
        return get_input_file_path()
    raise NotImplementedError(
        "ida_loader.get_path: only PATH_TYPE_CMD (the input file path) "
        "is backed by the loaded database; there is no IDB/ID0 file "
        "in --python mode"
    )


_NO_LOADER = "file loading/reloading is not modelled in --python mode"
_NO_PLUGINS = "IDA plugin loading is not modelled in --python mode"
_NO_IDB = "no IDB/ID0 database files exist in --python mode"
_NO_FILEMAP = "input-file offset mapping is not modelled"
_NO_DBFLAG = "database flags are not modelled"

get_basic_file_type = _unsupported("get_basic_file_type", _NO_LOADER)
get_file_type_name = _unsupported("get_file_type_name", _NO_LOADER)
load_binary_file = _unsupported("load_binary_file", _NO_LOADER)
process_archive = _unsupported("process_archive", _NO_LOADER)
gen_file = _unsupported("gen_file", _NO_LOADER)
gen_exe_file = _unsupported("gen_exe_file", _NO_LOADER)
file2base = _unsupported("file2base", _NO_LOADER)
base2file = _unsupported("base2file", _NO_LOADER)
reload_file = _unsupported("reload_file", _NO_LOADER)
load_ids_module = _unsupported("load_ids_module", _NO_LOADER)
get_input_file_size = _unsupported("get_input_file_size", _NO_LOADER)
set_import_ordinal = _unsupported("set_import_ordinal", _NO_LOADER)
set_import_name = _unsupported("set_import_name", _NO_LOADER)
get_fileregion_ea = _unsupported("get_fileregion_ea", _NO_FILEMAP)
get_fileregion_offset = _unsupported("get_fileregion_offset", _NO_FILEMAP)

get_plugin_options = _unsupported("get_plugin_options", _NO_PLUGINS)
find_plugin = _unsupported("find_plugin", _NO_PLUGINS)
load_plugin = _unsupported("load_plugin", _NO_PLUGINS)
unload_plugin = _unsupported("unload_plugin", _NO_PLUGINS)
run_plugin = _unsupported("run_plugin", _NO_PLUGINS)
load_and_run_plugin = _unsupported("load_and_run_plugin", _NO_PLUGINS)
load_if_needed = _unsupported("load_if_needed", _NO_PLUGINS)
is_remote = _unsupported("is_remote", _NO_PLUGINS)

get_idb_path = _unsupported("get_idb_path", _NO_IDB)
set_path = _unsupported("set_path", _NO_IDB)
save_database = _unsupported("save_database", _NO_IDB)
build_snapshot_tree = _unsupported("build_snapshot_tree", _NO_IDB)
flush_buffers = _unsupported("flush_buffers", _NO_IDB)
is_trusted_idb = _unsupported("is_trusted_idb", _NO_IDB)
is_database_flag = _unsupported("is_database_flag", _NO_DBFLAG)
set_database_flag = _unsupported("set_database_flag", _NO_DBFLAG)
clr_database_flag = _unsupported("clr_database_flag", _NO_DBFLAG)
get_elf_debug_file_directory = _unsupported(
    "get_elf_debug_file_directory", _NO_LOADER
)


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_loader.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
