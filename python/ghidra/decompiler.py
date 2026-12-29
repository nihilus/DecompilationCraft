"""Subset of Ghidra's decompiler API.

Ghidra: ``ghidra.app.decompiler.DecompInterface`` with
``openProgram(Program)`` then
``decompileFunction(Function, timeoutSecs, monitor)`` returning
``DecompileResults``; ``DecompileResults.getDecompiledFunction()``
returns a ``DecompiledFunction`` whose ``getC()`` is the C text.
Failures are reported via ``getErrorMessage()``, not exceptions —
that contract is kept here.
"""

import time

import dc_broker as _broker

from .listing import Function, Program


def _default_call(verb, *args):
    return _broker.call(verb, *args)


def _func_ea(function):
    if isinstance(function, Function):
        return int(function.entry_point)
    if hasattr(function, "getEntryPoint"):
        return int(function.getEntryPoint())
    if hasattr(function, "start_ea"):
        return int(function.start_ea)
    if hasattr(function, "entry_point"):
        return int(function.entry_point)
    return int(function)


class DecompiledFunction:
    """Wrapper around decompiled C text."""

    def __init__(self, c_text):
        self._c = str(c_text)

    def getC(self):
        return self._c

    c = property(getC)

    def __str__(self):
        return self._c

    def __repr__(self):
        return "<DecompiledFunction %d chars>" % len(self._c)


class DecompileResults:
    """Subset of Ghidra's ``DecompileResults``."""

    def __init__(self, function, c_text=None, error=None):
        self._function = function
        self._decompiled = DecompiledFunction(c_text) if error is None else None
        self._error = error

    def getDecompiledFunction(self):
        return self._decompiled

    def getErrorMessage(self):
        return self._error

    def getFunction(self):
        return self._function

    def wasSuccessful(self):
        return self._decompiled is not None

    # Pythonic aliases.
    succeeded = property(wasSuccessful)
    error_message = property(getErrorMessage)
    decompiled_function = property(getDecompiledFunction)

    def __repr__(self):
        if self._decompiled is None:
            return "<DecompileResults error=%r>" % (self._error,)
        return "<DecompileResults ok>"


class DecompInterface:
    """Subset of Ghidra's ``DecompInterface``."""

    def __init__(self, program=None, call=None):
        self._program = program
        self._call = call  # falls back to the program's transport
        self._opened = False

    def _transport(self):
        if self._call is not None:
            return self._call
        program_call = getattr(self._program, "_call", None)
        return program_call or _default_call

    def openProgram(self, program=None):
        """Bind to `program` (Ghidra loads its decompiler process
        here; here it only validates and remembers the transport).
        With no argument, binds a fresh :class:`Program` on the
        default broker transport."""
        if program is None:
            program = Program()
        self._program = program
        self._opened = True
        return True

    def closeProgram(self):
        self._opened = False

    def decompileFunction(self, function, timeout_secs=120, monitor=None, backend="hexrays"):
        """Decompile `function` to a :class:`DecompileResults`.

        `timeout_secs`/`monitor` follow Ghidra's signature (a
        monitor passed in the timeout slot is also accepted). They
        are honoured structurally, not preemptively: a monitor
        cancelled before the call short-circuits with an error
        result, and if the synchronous broker call takes longer
        than `timeout_secs` the result is an error naming the
        timeout — the call itself cannot be interrupted, so the
        elapsed time is reported, not prevented. `backend` is a
        DecompilationCraft extension (the host backend id).
        """
        if hasattr(timeout_secs, "isCancelled") and monitor is None:
            monitor, timeout_secs = timeout_secs, 120
        if not self._opened and self._program is None:
            return DecompileResults(function, error="decompiler not opened: call openProgram(program) first")
        if monitor is not None and monitor.isCancelled():
            return DecompileResults(function, error="decompile cancelled: task monitor was cancelled before the call")
        if monitor is not None:
            try:
                monitor.setMessage("decompiling %s" % (_func_ea(function),))
            except Exception:
                pass  # a monitor that rejects messages must not fail the decompile
        ea = _func_ea(function)
        started = time.monotonic()
        try:
            text = self._transport()("decompile", ea, backend)
        except NotImplementedError as exc:
            return DecompileResults(function, error=str(exc))
        except Exception as exc:  # DcError etc: Ghidra reports, not raises
            return DecompileResults(function, error=str(exc))
        elapsed = time.monotonic() - started
        if timeout_secs is not None and elapsed > float(timeout_secs):
            return DecompileResults(
                function,
                error=(
                    "decompile exceeded timeout of %ss (took %.3fs; the "
                    "host call is synchronous and cannot be preempted)"
                    % (timeout_secs, elapsed)
                ),
            )
        if monitor is not None and monitor.isCancelled():
            return DecompileResults(function, error="decompile cancelled: task monitor was cancelled during the call")
        return DecompileResults(function, c_text=str(text))

    # Short spelling used by many scripts/examples.
    decompile = decompileFunction

    def dispose(self):
        self.closeProgram()
