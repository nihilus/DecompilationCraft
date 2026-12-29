"""``TaskMonitor`` + transaction helper (subset).

Ghidra's ``TaskMonitor`` is a cooperative cancellation/progress
token passed to long operations (decompile, analysis). There is no
background work to cancel here — broker calls are synchronous — so
this is a structural stand-in: code that sets messages/progress and
checks ``isCancelled()`` (GhidraScript idiom) works unchanged, and
``DecompInterface`` honours a pre-cancelled monitor and a timeout
(post-hoc: the broker call itself cannot be preempted).
"""

import contextlib
import time


class CancelledError(RuntimeError):
    """Raised by ``TaskMonitor.checkCancelled()`` (Ghidra: CancelledException)."""


class TaskMonitor:
    """Subset of Ghidra's ``TaskMonitor`` interface."""

    def __init__(self, timeout_seconds=None):
        # Optional cooperative deadline: isCancelled() becomes True
        # once it passes. Nothing interrupts a running broker call.
        self._timeout = None if timeout_seconds is None else float(timeout_seconds)
        self._deadline = None if self._timeout is None else time.monotonic() + self._timeout
        self._cancelled = False
        self._message = ""
        self._progress = 0
        self._maximum = 0

    def isCancelled(self):
        if self._cancelled:
            return True
        return self._deadline is not None and time.monotonic() >= self._deadline

    cancelled = property(isCancelled)

    def cancel(self):
        self._cancelled = True

    def checkCancelled(self):
        if self.isCancelled():
            raise CancelledError("task cancelled")

    def setMessage(self, message):
        self._message = "" if message is None else str(message)

    def getMessage(self):
        return self._message

    message = property(getMessage, setMessage)

    def setProgress(self, value):
        self._progress = int(value)

    def getProgress(self):
        return self._progress

    progress = property(getProgress, setProgress)

    def incrementProgress(self, amount=1):
        self._progress += int(amount)

    def setMaximum(self, maximum):
        self._maximum = int(maximum)

    def getMaximum(self):
        return self._maximum

    maximum = property(getMaximum, setMaximum)

    def initialize(self, maximum):
        """Ghidra ``initialize(max)``: reset progress, set the max."""
        self._maximum = int(maximum)
        self._progress = 0

    def __repr__(self):
        return "<TaskMonitor progress=%d/%d cancelled=%s>" % (
            self._progress,
            self._maximum,
            self.isCancelled(),
        )


@contextlib.contextmanager
def transaction(program, description=""):
    """Context manager form of ``Program.startTransaction``.

    Honest no-op semantics: broker mutations (renames/comments/
    patches via the IDA shims) apply immediately, so there is no
    undo on rollback — ``endTransaction(token, commit=False)`` only
    warns. This exists so ``with transaction(program, "name"):``
    scripts run as written, not to imply atomicity.
    """
    token = program.startTransaction(description)
    try:
        yield token
    except BaseException:
        program.endTransaction(token, commit=False)
        raise
    program.endTransaction(token, commit=True)
