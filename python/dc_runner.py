"""Entry point for ``decompilation-craft --python SCRIPT``.

Invoked as ``python3 -u -m dc_runner SCRIPT [ARGS...]`` with
``PYTHONPATH`` set to this directory. Installs the broker (which
replaces ``sys.stdout`` with a forwarding writer; fd 1/stdin
belong to the broker channel) and runs the user script with
``__name__ == "__main__"`` and ``sys.argv = [SCRIPT, ARGS...]``.

The script's directory is appended to ``sys.path`` so sibling
helper modules can be imported. Tracebacks go to the inherited
stderr. ``SystemExit`` propagates as this process's exit code
(the Rust host maps any non-zero code to 3, like ``--idc``).
"""

import os
import runpy
import sys


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("usage: python3 -m dc_runner SCRIPT [ARGS...]\n")
        return 2
    script = argv[1]
    # The IDA-API shims live in ida/ next to this runner; put that
    # directory on sys.path so scripts can `import idaapi` (and the
    # shims can import each other) with PYTHONPATH set only here.
    ida_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ida")
    if os.path.isdir(ida_dir) and ida_dir not in sys.path:
        sys.path.insert(0, ida_dir)
    import dc_broker

    os.environ[dc_broker.BROKER_ENV] = "1"
    dc_broker.install()
    script_dir = os.path.dirname(os.path.abspath(script))
    if script_dir not in sys.path:
        sys.path.append(script_dir)
    sys.argv = [script] + argv[2:]
    try:
        runpy.run_path(script, run_name="__main__")
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        sys.stderr.write("%s\n" % (code,))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
