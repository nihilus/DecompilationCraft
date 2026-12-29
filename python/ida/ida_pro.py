"""`ida_pro` shim: pure-Python container basics.

IDA's C++ ``qvector<T>``/``qstring``/``qbytes`` have no host model
here, so scripts get value-semantics equivalents over plain Python
containers: :class:`qvector` (a ``list`` subclass) and the
``qvector_*`` free helpers that mutate any list in place, plus
:class:`qstring` (a ``str`` subclass) and :class:`qbytes` (a
``bytes`` subclass). Typed spellings (``qvector_int8``,
``bytevec_t``, ...) are aliases of the same untyped container;
element types are not checked.

Subset semantics (documented divergence from C++): ``front`` /
``back`` / ``at`` / ``pop_back`` on an empty or out-of-range
container raise ``IndexError`` instead of invoking undefined
behaviour; ``at`` rejects negative indexes. ``qstring.append`` and
``qbytes.push_back`` return a new object (the subclasses are
immutable), unlike the C++ mutators.

Everything else in ``ida_pro`` (memory, threading, the C++-bound
templates) still raises ``NotImplementedError`` naming the entry
point. See docs/PYTHON_API.md.
"""

__all__ = [
    "qvector",
    "qvector_size",
    "qvector_push_back",
    "qvector_pop_back",
    "qvector_empty",
    "qvector_clear",
    "qvector_front",
    "qvector_back",
    "qvector_at",
    "qstring",
    "qbytes",
]


class qvector(list):
    """A ``qvector<T>`` as a plain list with IDA method spellings."""

    def size(self):
        return len(self)

    def empty(self):
        return len(self) == 0

    def push_back(self, value):
        self.append(value)

    def pop_back(self):
        if not self:
            raise IndexError("qvector.pop_back from an empty qvector")
        return self.pop()

    def clear(self):
        del self[:]

    def front(self):
        if not self:
            raise IndexError("qvector.front on an empty qvector")
        return self[0]

    def back(self):
        if not self:
            raise IndexError("qvector.back on an empty qvector")
        return self[-1]

    def at(self, index):
        if index < 0 or index >= len(self):
            raise IndexError("qvector.at index out of range: %r" % (index,))
        return self[index]


# Typed IDA spellings: same untyped container, elements unchecked.
qvector_int8 = qvector
qvector_uint8 = qvector
qvector_int16 = qvector
qvector_uint16 = qvector
qvector_int = qvector
qvector_uint = qvector
qvector_int32 = qvector
qvector_uint32 = qvector
qvector_int64 = qvector
qvector_uint64 = qvector
qvector_ea_t = qvector
bytevec_t = qvector
strvec_t = qvector
qvector_t = qvector
__all__ += [
    "qvector_int8",
    "qvector_uint8",
    "qvector_int16",
    "qvector_uint16",
    "qvector_int",
    "qvector_uint",
    "qvector_int32",
    "qvector_uint32",
    "qvector_int64",
    "qvector_uint64",
    "qvector_ea_t",
    "bytevec_t",
    "strvec_t",
    "qvector_t",
]


def qvector_size(vec):
    return len(vec)


def qvector_push_back(vec, value):
    vec.append(value)


def qvector_pop_back(vec):
    if not vec:
        raise IndexError("qvector_pop_back from an empty vector")
    return vec.pop()


def qvector_empty(vec):
    return len(vec) == 0


def qvector_clear(vec):
    del vec[:]


def qvector_front(vec):
    if not vec:
        raise IndexError("qvector_front on an empty vector")
    return vec[0]


def qvector_back(vec):
    if not vec:
        raise IndexError("qvector_back on an empty vector")
    return vec[-1]


def qvector_at(vec, index):
    if index < 0 or index >= len(vec):
        raise IndexError("qvector_at index out of range: %r" % (index,))
    return vec[index]


class qstring(str):
    """A ``qstring`` as an immutable string value."""

    def __new__(cls, value=""):
        if value is None:
            value = ""
        elif isinstance(value, (bytes, bytearray)):
            value = bytes(value).decode("utf-8", "surrogateescape")
        else:
            value = str(value)
        return str.__new__(cls, value)

    def size(self):
        return len(self)

    def length(self):
        return len(self)

    def empty(self):
        return len(self) == 0

    def append(self, suffix):
        # Immutable: returns a new qstring (see module docstring).
        return qstring(str(self) + str(suffix))

    def c_str(self):
        return str(self)


class qbytes(bytes):
    """A ``qbytes`` as an immutable bytes value."""

    def __new__(cls, value=b""):
        if value is None:
            value = b""
        elif isinstance(value, str):
            value = value.encode("utf-8", "surrogateescape")
        return bytes.__new__(cls, bytes(value))

    def size(self):
        return len(self)

    def length(self):
        return len(self)

    def empty(self):
        return len(self) == 0

    def at(self, index):
        if index < 0 or index >= len(self):
            raise IndexError("qbytes.at index out of range: %r" % (index,))
        return self[index]

    def push_back(self, byte):
        # Immutable: returns a new qbytes (see module docstring).
        return qbytes(bytes(self) + bytes([int(byte) & 0xFF]))


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_pro.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
