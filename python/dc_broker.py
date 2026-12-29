"""Low-level broker client for the DecompilationCraft --python host.

The Rust binary spawns ``python3 -u -m dc_runner SCRIPT`` and
speaks one JSON object per line on the child's stdin/stdout.
This module is the Python end of that channel: it encodes a
request, writes it to fd 1, reads one reply line from fd 0, and
decodes the result. Bytes travel as ``{"__b": "<hex>"}``.

``dc_runner`` installs a single broker instance before running
the user script; every shim module (`idaapi`, ...) goes through
:func:`call`. Outside ``--python`` mode (plain ``python3``) any
call raises ``RuntimeError`` instead of guessing.
"""

import io
import json
import os

BROKER_ENV = "DC_PYTHON_BROKER"
MAX_REPLY_LINE_BYTES = 48 * 1024 * 1024


class DcError(RuntimeError):
    """A broker request failed on the Rust host side (not 'unsupported')."""


_broker = None


def _encode(value):
    if isinstance(value, (bytes, bytearray)):
        return {"__b": bytes(value).hex()}
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return [_encode(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _encode(item) for key, item in value.items()}
    raise TypeError("cannot encode %r for the python broker" % (value,))


def _decode(value):
    if isinstance(value, dict):
        if set(value) == {"__b"}:
            return bytes.fromhex(value["__b"])
        return {key: _decode(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode(item) for item in value]
    return value


def _write_all(fd, data):
    while data:
        written = os.write(fd, data)
        data = data[written:]


class Broker:
    """One request/response channel to the Rust host (fd 0/1)."""

    def __init__(self):
        self._next_id = 1
        self._buffer = b""

    def _readline(self):
        while b"\n" not in self._buffer:
            if len(self._buffer) > MAX_REPLY_LINE_BYTES:
                raise DcError("python broker: host reply line too long")
            chunk = os.read(0, 65536)
            if not chunk:
                raise DcError("python broker: host closed the channel")
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        if len(line) > MAX_REPLY_LINE_BYTES:
            raise DcError("python broker: host reply line too long")
        return line.decode("utf-8")

    def call(self, verb, *args):
        request_id = self._next_id
        self._next_id += 1
        payload = json.dumps(
            {"id": request_id, "verb": verb, "args": [_encode(a) for a in args]},
            separators=(",", ":"),
        )
        _write_all(1, (payload + "\n").encode("utf-8"))
        reply = json.loads(self._readline())
        if not reply.get("ok"):
            message = "%s: %s" % (verb, reply.get("error", "broker error"))
            if reply.get("kind") == "NotImplemented":
                raise NotImplementedError(message)
            raise DcError(message)
        return _decode(reply.get("result"))

    def call_idc(self, name, *args):
        """Delegate one IDC-host operation by IDA name."""
        return self.call("idc", name, list(args))


def get_broker():
    global _broker
    if _broker is None:
        if os.environ.get(BROKER_ENV) != "1":
            raise RuntimeError(
                "DecompilationCraft python bindings are only available under "
                "`decompilation-craft --python SCRIPT` (started without the "
                "dc_runner broker)"
            )
        _broker = Broker()
    return _broker


def call(verb, *args):
    return get_broker().call(verb, *args)


def call_idc(name, *args):
    return get_broker().call_idc(name, *args)


class BrokerStdout(io.TextIOBase):
    """Replacement ``sys.stdout``: forwards each write to the host,
    which prints it verbatim to the real stdout. ``print``,
    ``sys.stdout.write`` and friends all land here."""

    encoding = "utf-8"

    def write(self, text):
        if not isinstance(text, str):
            text = str(text)
        if text:
            call("stdout", text)
        return len(text)

    def flush(self):
        pass

    def isatty(self):
        return False


def install():
    """Install the broker stdout and return the broker."""
    broker = get_broker()
    _write_all(1, b"")  # no-op; keeps fd 1 owned by the broker below
    import sys

    sys.stdout = BrokerStdout()
    return broker
