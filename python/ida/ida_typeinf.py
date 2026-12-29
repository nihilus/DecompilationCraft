"""`ida_typeinf` subset shim: a name/shape `tinfo_t`.

This is deliberately not IDA's type system. A `tinfo_t` wraps a
normalised type-name string (e.g. `"int"`, `"char[16]"`,
`"Point *"`) plus its size; there is no per-address type store,
so `apply_tinfo`/`set_tinfo` still raise rather than being
half-applied to function prototypes.

Implemented subset:

- `tinfo_t()` -> empty (`is_unknown()`); `tinfo_t(name)` resolves
  primitive names by table and user names against the broker
  `structs` verb (LocalTypes). An unknown plain name ("Point"
  with no such LocalType) yields the empty tinfo. Pointer/array/
  function *shapes* (`"Point *"`, `"char[16]"`) are kept as-is
  even when the base name is unknown. `tinfo_t(other)` copies.
  Sizes follow an LP64-ish table (`long` = 8); `size_t`/`ea_t`
  and pointers use the address size (broker `info` heuristic,
  default 8). Unknown size reads as `BADADDR`.
- `parse_decl(decl)` for simple declarations (`int x`, `int *p`,
  `char buf[16]`, `Point *pt`, type-only `int`): returns
  `(tinfo, consumed)`, or `-1` on failure. `consumed` counts up
  to the end of the declarator (excluding a trailing `;`).
  Function declarators and other shapes fail with `-1`. Unlike
  the constructor, a plain declaration keeps an unresolved base
  name (size `BADADDR` until it resolves via `structs`).
  The IDA form `parse_decl(tinfo, til, decl, flags)` is also
  accepted: it fills `tinfo` and returns `consumed` (or `-1`,
  leaving `tinfo` unchanged).
- `get_tinfo(ea)`: the name at `ea` (broker `names`, which
  includes data symbols) resolved as a type, or `None` when it
  does not resolve. The IDA form `get_tinfo(tinfo, ea)` fills
  the tinfo and returns a bool.
- Methods: `get_size`, `get_named_type`/`get_type_name`,
  `is_unknown`, `is_func`/`is_ptr`/`is_array`/`is_struct`/
  `is_union`/`is_enum` (by name shape; a resolved LocalType
  counts as a struct, as enums share that store), `clear`,
  `copy`, `dstr`, `__str__`/`__repr__`/`__eq__`.

Everything else raises `NotImplementedError` naming the entry
point. Broker-less use works for primitives and shapes: broker
resolution simply finds nothing. See docs/PYTHON_API.md.
"""

import re

import dc_broker as _broker
import idaapi

BADADDR = idaapi.BADADDR

__all__ = ["tinfo_t", "parse_decl", "get_tinfo"]

# LP64-ish primitive sizes; None means "address size".
_PRIMITIVE_SIZES = {
    "void": 0,
    "bool": 1,
    "_Bool": 1,
    "char": 1,
    "signed char": 1,
    "unsigned char": 1,
    "byte": 1,
    "int8_t": 1,
    "uint8_t": 1,
    "u8": 1,
    "short": 2,
    "short int": 2,
    "signed short": 2,
    "unsigned short": 2,
    "int16_t": 2,
    "uint16_t": 2,
    "u16": 2,
    "char16_t": 2,
    "int": 4,
    "signed int": 4,
    "signed": 4,
    "unsigned": 4,
    "unsigned int": 4,
    "int32_t": 4,
    "uint32_t": 4,
    "u32": 4,
    "float": 4,
    "wchar_t": 4,
    "char32_t": 4,
    "long": 8,
    "long int": 8,
    "unsigned long": 8,
    "signed long": 8,
    "long long": 8,
    "long long int": 8,
    "unsigned long long": 8,
    "int64_t": 8,
    "uint64_t": 8,
    "u64": 8,
    "double": 8,
    "size_t": None,
    "ssize_t": None,
    "ptrdiff_t": None,
    "ea_t": None,
    "SEL": None,
}

_PREFIXES = ("struct ", "union ", "enum ")
_ARRAY_RE = re.compile(r"^(?P<elem>.+?)\[\s*(?P<count>\d*)\s*\]$")
_DECL_RE = re.compile(
    r"^(?P<base>[A-Za-z_][\w ]*?)\s*"
    r"(?P<stars>(?:\*\s*)*)"
    r"(?P<name>[A-Za-z_]\w*)?\s*"
    r"(?P<array>\[\s*\d*\s*\])?\s*$"
)

_structs_cache = None
_addr_size_cache = None


def _broker_structs():
    global _structs_cache
    if _structs_cache is None:
        try:
            _structs_cache = _broker.call("structs")
        except Exception:
            return []
    return _structs_cache


def _addr_size():
    global _addr_size_cache
    if _addr_size_cache is not None:
        return _addr_size_cache
    _addr_size_cache = 8
    try:
        info = _broker.call("info") or {}
    except Exception:
        return _addr_size_cache
    text = ("%s %s" % (info.get("isa", ""), info.get("arch", ""))).lower()
    if any(tok in text for tok in ("x86_64", "aarch64", "wasm64", "mips64", "ppc64", "riscv64")):
        return _addr_size_cache
    if any(tok in text for tok in ("i386", "wasm32", "riscv32", " arm", "mips", " x86")):
        _addr_size_cache = 4
    return _addr_size_cache


def _split_prefix(text):
    for prefix in _PREFIXES:
        if text.startswith(prefix):
            return prefix.strip(), text[len(prefix):].strip()
    return "", text


def _normalise(text):
    text = " ".join(str(text).strip().split())
    text = re.sub(r"\s*\*\s*", " *", text).strip()
    text = re.sub(r"\s*\[\s*", "[", text)
    text = re.sub(r"\s*\]\s*$", "]", text)
    return text


def _struct_size(name):
    for item in _broker_structs():
        if item.get("name") == name:
            return int(item.get("size", 0))
    return None


def _primitive_size(name, addr_size):
    if name not in _PRIMITIVE_SIZES:
        return None
    size = _PRIMITIVE_SIZES[name]
    return addr_size if size is None else size


def _base_size(base, addr_size):
    """Size of a plain (non-pointer, non-array) base name, or None."""
    _prefix, bare = _split_prefix(base)
    size = _primitive_size(bare, addr_size)
    if size is not None:
        return size
    return _struct_size(bare)


def _expr_size(text, addr_size):
    if not text:
        return BADADDR
    if "(" in text:
        return addr_size
    match = _ARRAY_RE.match(text)
    if match:
        if not match.group("count"):
            return BADADDR
        elem = _expr_size(match.group("elem").strip(), addr_size)
        if elem == BADADDR:
            return BADADDR
        return elem * int(match.group("count"))
    if text.rstrip().endswith("*"):
        return addr_size
    size = _base_size(text, addr_size)
    return BADADDR if size is None else size


def _is_named(text):
    prefix, bare = _split_prefix(text)
    if prefix:
        return True
    match = _ARRAY_RE.match(text)
    if match:
        return _is_named(match.group("elem").strip().rstrip("*").strip())
    if text.rstrip().endswith("*"):
        return _is_named(text.rstrip().rstrip("*").strip())
    return _struct_size(bare) is not None


class tinfo_t:
    """A type-name string plus size (see module docstring)."""

    def __init__(self, arg=None, addr_size=None):
        self._text = ""
        self._named = False
        self._addr_size = int(addr_size) if addr_size else _addr_size()
        self._size = None
        if arg is None:
            return
        if isinstance(arg, tinfo_t):
            self._text = arg._text
            self._named = arg._named
            self._addr_size = arg._addr_size
            self._size = arg._size
            return
        if not isinstance(arg, str):
            raise TypeError("tinfo_t() takes a type name or a tinfo_t, not %r" % (arg,))
        text = _normalise(arg)
        if not text:
            return
        shaped = (
            "(" in text
            or _ARRAY_RE.match(text)
            or text.rstrip().endswith("*")
        )
        if shaped:
            self._text = text
            self._named = _is_named(text)
            return
        if _base_size(text, self._addr_size) is None:
            return  # unknown plain name -> empty tinfo
        self._text = text
        self._named = _is_named(text)

    @classmethod
    def _from_expr(cls, text, addr_size=None, size=None):
        obj = object.__new__(cls)
        obj._text = text
        obj._named = _is_named(text)
        obj._addr_size = int(addr_size) if addr_size else _addr_size()
        obj._size = size
        return obj

    def _fields(self, other):
        other._text = self._text
        other._named = self._named
        other._addr_size = self._addr_size
        other._size = self._size

    # -- queries ---------------------------------------------------
    def is_unknown(self):
        return not self._text

    def get_size(self):
        if self._size is not None:
            return self._size
        return _expr_size(self._text, self._addr_size)

    def get_named_type(self):
        if not self._named:
            return None
        bare = self._text
        match = _ARRAY_RE.match(bare)
        if match:
            bare = match.group("elem").strip()
        bare = bare.rstrip().rstrip("*").strip()
        return _split_prefix(bare)[1]

    def get_type_name(self):
        return self._text

    def is_func(self):
        return "(" in self._text

    def is_array(self):
        return bool(_ARRAY_RE.match(self._text))

    def is_ptr(self):
        text = _ARRAY_RE.sub(lambda m: m.group("elem").strip(), self._text)
        return text.rstrip().endswith("*")

    def is_struct(self):
        if self.is_array() or self.is_ptr():
            return False
        prefix, _bare = _split_prefix(self._text)
        return prefix == "struct" or (self._named and prefix in ("", "struct"))

    def is_union(self):
        if self.is_array() or self.is_ptr():
            return False
        return _split_prefix(self._text)[0] == "union"

    def is_enum(self):
        if self.is_array() or self.is_ptr():
            return False
        return _split_prefix(self._text)[0] == "enum"

    # -- mutation --------------------------------------------------
    def clear(self):
        self._text = ""
        self._named = False
        self._size = None

    def copy(self):
        return tinfo_t(self)

    def dstr(self):
        return self._text

    # -- dunder ------------------------------------------------------
    def __str__(self):
        return self._text

    def __repr__(self):
        if not self._text:
            return "<tinfo_t unknown>"
        return "<tinfo_t %r>" % (self._text,)

    def __eq__(self, other):
        if isinstance(other, tinfo_t):
            return self._text == other._text
        return NotImplemented

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        raise NotImplementedError(
            "ida_typeinf.tinfo_t.%s is not implemented by the "
            "DecompilationCraft Python bindings (see "
            "docs/PYTHON_API.md)" % name
        )


def _parse_simple_decl(decl):
    """(tinfo, consumed) for a simple declaration, or None."""
    if not isinstance(decl, str) or "(" in decl:
        return None
    text = decl.strip()
    if text.endswith(";"):
        text = text[:-1].rstrip()
    match = _DECL_RE.match(text)
    if not match:
        return None
    base = " ".join(match.group("base").split())
    if not base:
        return None
    bare = _split_prefix(base)[1]
    if base not in _PRIMITIVE_SIZES and (
        " " in bare or not bare.replace("_", "a").isalnum()
    ):
        return None
    stars = match.group("stars").count("*")
    array = match.group("array")
    expr = base + " *" * stars
    if array:
        expr += "[%s]" % array.strip()[1:-1].strip()
    expr = _normalise(expr)
    size = None
    if not stars and not array:
        size = _base_size(base, _addr_size())
    consumed = decl.find(text) + len(text) if text else 0
    return tinfo_t._from_expr(expr, size=size), consumed


def parse_decl(tinfo_or_decl, til=None, decl=None, flags=0):
    """Parse a simple declaration (see module docstring).

    `parse_decl(decl)` -> `(tinfo, consumed)` or `-1`.
    `parse_decl(tinfo, til, decl, flags)` fills `tinfo` and
    returns `consumed`, or `-1` leaving `tinfo` unchanged.
    """
    if isinstance(tinfo_or_decl, tinfo_t):
        parsed = _parse_simple_decl(decl if decl is not None else til)
        if parsed is None:
            return -1
        tinfo, consumed = parsed
        tinfo._fields(tinfo_or_decl)
        return consumed
    if isinstance(tinfo_or_decl, str) and til is None and decl is None:
        parsed = _parse_simple_decl(tinfo_or_decl)
        return -1 if parsed is None else parsed
    raise TypeError("parse_decl expects (decl) or (tinfo, til, decl, flags)")


def get_tinfo(tinfo_or_ea, ea=None):
    """`get_tinfo(ea)` -> tinfo_t or None; `get_tinfo(tinfo, ea)`
    fills the tinfo and returns a bool (see module docstring)."""
    fill = isinstance(tinfo_or_ea, tinfo_t)
    addr = ea if fill else tinfo_or_ea
    result = None
    try:
        names = {item["ea"]: item["name"] for item in _broker.call("names")}
    except Exception:
        names = {}
    name = names.get(addr)
    if name:
        candidate = tinfo_t(name)
        if not candidate.is_unknown():
            result = candidate
    if fill:
        if result is None:
            return False
        result._fields(tinfo_or_ea)
        return True
    return result


def _unsupported(name):
    def func(*args, **kwargs):
        raise NotImplementedError(
            "ida_typeinf.%s is not implemented by the "
            "DecompilationCraft Python bindings (no per-address "
            "type store; see docs/PYTHON_API.md)" % name
        )

    func.__name__ = name
    return func


apply_tinfo = _unsupported("apply_tinfo")
set_tinfo = _unsupported("set_tinfo")
guess_tinfo = _unsupported("guess_tinfo")
get_idati_by_name = _unsupported("get_idati_by_name")
get_idati = _unsupported("get_idati")
create_tinfo = _unsupported("create_tinfo")


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    raise NotImplementedError(
        "ida_typeinf.%s is not implemented by the DecompilationCraft "
        "Python bindings (see docs/PYTHON_API.md)" % name
    )
