"""Core Ghidra program-model objects over the DC broker.

Mirrors the parts of Ghidra's Java model (``ghidra.program.model``)
that headless PyGhidra / GhidraScript examples use most:
``Program``, ``FunctionManager``/``Function``, ``Listing``/
``Instruction``, ``Memory``/``MemoryBlock``, plus the address
model (``Address``/``MemorySpace``/``AddressSetView``), symbols,
references, external locations and transactions.

Every object carries the broker ``call`` callable of its owning
:class:`Program` (default: ``dc_broker.call``), so tests and other
hosts can inject a stub transport via ``Program(call=...)``.
Nothing here talks to a JVM: Ghidra's ``Program`` is a DomainObject
in a Project; here the Rust host loads exactly one database before
the script starts (see docs/PYTHON_API.md, "Limits").
"""

import re as _re
import warnings as _warnings

import dc_broker as _broker

from .taskmonitor import transaction as _transaction_cm


def _default_call(verb, *args):
    return _broker.call(verb, *args)


def _idc_call(call, name, *args):
    """Call one IDC-host operation through the generic ``idc`` verb."""
    return (call or _default_call)("idc", name, list(args))


def _ea(addr):
    """Broker address (int) for an Address / Function / Symbol / Instruction / int."""
    if addr is None:
        return None
    if isinstance(addr, Function):
        return addr.entry_point
    if isinstance(addr, Symbol):
        return addr.address
    if isinstance(addr, Instruction):
        return addr.getAddress()
    return int(addr)


def _coerce_space(space):
    if space is None:
        return DEFAULT_ADDRESS_SPACE
    return space if isinstance(space, MemorySpace) else MemorySpace(space or "ram")


class MemorySpace:
    """The host's single flat address space (Ghidra ``MemorySpace``).

    There is exactly one space in this model; it is named ``"ram"``
    by default, matching Ghidra's default-space naming for main
    memory. Other spaces (``"overlay"``, ``"register"``, ...) do
    not exist here and are not silently mapped onto it.
    """

    def __init__(self, name="ram"):
        self._name = str(name)

    def getName(self):
        return self._name

    def getAddressableUnitSize(self):
        return 1

    def getSize(self):
        """Address width in bits (host addresses are u64)."""
        return 64

    name = property(getName)

    def __eq__(self, other):
        if isinstance(other, MemorySpace):
            return self._name == other._name
        if isinstance(other, str):
            return self._name == other
        return NotImplemented

    def __hash__(self):
        return hash(self._name)

    def __repr__(self):
        return "MemorySpace(%r)" % (self._name,)

    def __str__(self):
        return self._name


DEFAULT_ADDRESS_SPACE = MemorySpace("ram")


class Address(int):
    """A Ghidra ``Address``: int offset in a :class:`MemorySpace`.

    Subclasses ``int`` (the offset), so broker calls, dict keys and
    arithmetic written against the older int-shaped shim keep
    working. ``Address(offset)`` / ``Address(offset, space)`` /
    ``Address(space, offset)`` are all accepted; the space defaults
    to ``"ram"``. Arithmetic returns ``Address`` in the same space;
    comparing across spaces raises instead of guessing.
    """

    def __new__(cls, offset=0, space=None):
        if isinstance(offset, MemorySpace) and space is not None:
            offset, space = space, offset
        addr = int.__new__(cls, int(offset))
        addr._space = _coerce_space(space)
        return addr

    # -- Ghidra Address API -----------------------------------------
    def getOffset(self):
        return int(self)

    def getMemorySpace(self):
        return getattr(self, "_space", DEFAULT_ADDRESS_SPACE)

    def getAddressableUnitSize(self):
        return 1

    def add(self, amount):
        return Address(int(self) + int(amount), self.getMemorySpace())

    def addWrap(self, amount):
        return self.add(amount)

    def addNoWrap(self, amount):
        result = int(self) + int(amount)
        if result < 0 or result > 0xFFFFFFFFFFFFFFFF:
            raise OverflowError("Address.addNoWrap: %r is out of range" % (result,))
        return Address(result, self.getMemorySpace())

    def subtract(self, amount):
        return Address(int(self) - int(amount), self.getMemorySpace())

    def subtractWrap(self, amount):
        return self.subtract(amount)

    def subtractNoWrap(self, amount):
        result = int(self) - int(amount)
        if result < 0 or result > 0xFFFFFFFFFFFFFFFF:
            raise OverflowError(
                "Address.subtractNoWrap: %r is out of range" % (result,)
            )
        return Address(result, self.getMemorySpace())

    def next(self):
        return self.add(1)

    def prev(self):
        return self.subtract(1)

    previous = prev

    def compareTo(self, other):
        other_space = getattr(other, "getMemorySpace", None)
        if other_space is not None and other_space() != self.getMemorySpace():
            raise ValueError(
                "Address.compareTo: different address spaces (%r vs %r)"
                % (self.getMemorySpace(), other_space())
            )
        other_offset = int(other)
        if int(self) < other_offset:
            return -1
        if int(self) > other_offset:
            return 1
        return 0

    def toString(self, show_space=False):
        if show_space:
            return "%s:0x%08x" % (self.getMemorySpace(), int(self))
        return "0x%08x" % int(self)

    # Pythonic aliases / operators.
    offset = property(lambda self: int(self))

    def __add__(self, amount):
        if isinstance(amount, Address):
            raise TypeError(
                "Address + Address is undefined; use subtract() for a distance"
            )
        return self.add(amount)

    def __radd__(self, amount):
        if isinstance(amount, Address):
            raise TypeError(
                "Address + Address is undefined; use subtract() for a distance"
            )
        return self.add(amount)

    def __sub__(self, other):
        if isinstance(other, Address):
            self.compareTo(other)  # same-space check (raises cross-space)
            return int(self) - int(other)
        return self.subtract(other)

    def __repr__(self):
        return self.toString()

    def __str__(self):
        return self.toString()


def _range_bounds(item):
    """(min, max) inclusive bounds for a range-like argument."""
    if isinstance(item, AddressRange):
        return item.min_address, item.max_address
    if isinstance(item, (tuple, list)) and len(item) == 2:
        return Address(item[0]), Address(item[1])
    raise TypeError("cannot interpret %r as an address range" % (item,))


class AddressRange:
    """One inclusive ``[min, max]`` range (Ghidra ``AddressRange``)."""

    def __init__(self, min_addr, max_addr):
        self._min = Address(min_addr)
        self._max = Address(max_addr)
        if int(self._max) < int(self._min):
            raise ValueError("AddressRange: max %s < min %s" % (self._max, self._min))

    def getMinAddress(self):
        return self._min

    def getMaxAddress(self):
        return self._max

    def getNumAddresses(self):
        return int(self._max) - int(self._min) + 1

    def contains(self, addr):
        if isinstance(addr, AddressSetView):
            return all(self.contains(rng) for rng in addr._ranges)
        if isinstance(addr, AddressRange):
            return int(self._min) <= int(addr._min) and int(addr._max) <= int(self._max)
        return int(self._min) <= int(addr) <= int(self._max)

    def intersects(self, other):
        lo, hi = _range_bounds(other)
        return int(lo) <= int(self._max) and int(self._min) <= int(hi)

    def intersection(self, other):
        lo, hi = _range_bounds(other)
        lo = max(int(self._min), int(lo))
        hi = min(int(self._max), int(hi))
        return AddressRange(lo, hi) if lo <= hi else None

    intersect = intersection

    def __contains__(self, addr):
        return self.contains(addr)

    def __iter__(self):
        return iter(range(int(self._min), int(self._max) + 1))

    def __eq__(self, other):
        if isinstance(other, AddressRange):
            return self._min == other._min and self._max == other._max
        return NotImplemented

    def __hash__(self):
        return hash((int(self._min), int(self._max), str(self._min.getMemorySpace())))

    def __repr__(self):
        return "%s-%s" % (self._min, self._max)

    min_address = property(getMinAddress)
    max_address = property(getMaxAddress)
    num_addresses = property(getNumAddresses)


def _merge_ranges(ranges):
    """Sorted, non-overlapping ranges (adjacent ranges coalesce)."""
    ordered = sorted(ranges, key=lambda r: (int(r.min_address), int(r.max_address)))
    merged = []
    for rng in ordered:
        if merged and int(rng.min_address) <= int(merged[-1].max_address) + 1:
            if int(rng.max_address) > int(merged[-1].max_address):
                merged[-1] = AddressRange(merged[-1].min_address, rng.max_address)
        else:
            merged.append(AddressRange(rng.min_address, rng.max_address))
    return merged


class AddressSetView:
    """A set of inclusive ranges (subset of Ghidra ``AddressSetView``).

    Construct from nothing, an :class:`AddressRange`, an iterable
    of ranges/``(min, max)`` pairs, or an iterable of addresses.
    """

    def __init__(self, ranges=None):
        self._ranges = []
        if ranges is not None:
            self._add_all(ranges)

    def _add_all(self, items):
        if isinstance(items, (AddressRange, AddressSetView)):
            self._ranges.extend(
                items._ranges if isinstance(items, AddressSetView) else [items]
            )
            return
        if isinstance(items, (Address, int)):
            self._ranges.append(AddressRange(items, items))
            return
        for item in items:
            if isinstance(item, AddressRange):
                self._ranges.append(item)
            elif isinstance(item, (tuple, list)) and len(item) == 2:
                self._ranges.append(AddressRange(item[0], item[1]))
            else:  # a single address
                self._ranges.append(AddressRange(item, item))
        self._ranges = _merge_ranges(self._ranges)

    def addRange(self, min_addr, max_addr=None):
        rng = (
            min_addr
            if max_addr is None and isinstance(min_addr, AddressRange)
            else AddressRange(min_addr, max_addr)
        )
        self._ranges = _merge_ranges(self._ranges + [rng])

    def add(self, addr):
        self.addRange(addr, addr)

    def getMinAddress(self):
        return self._ranges[0].min_address if self._ranges else None

    def getMaxAddress(self):
        return self._ranges[-1].max_address if self._ranges else None

    def getNumAddresses(self):
        return sum(r.getNumAddresses() for r in self._ranges)

    def getRanges(self):
        return list(self._ranges)

    ranges = property(getRanges)

    def contains(self, addr):
        if isinstance(addr, AddressSetView):
            return all(self.contains(r) for r in addr._ranges)
        if isinstance(addr, AddressRange):
            return any(r.contains(addr) for r in self._ranges)
        return any(r.contains(addr) for r in self._ranges)

    def intersects(self, other):
        other = other if isinstance(other, AddressSetView) else AddressSetView(other)
        return any(a.intersects(b) for a in self._ranges for b in other._ranges)

    def intersection(self, other):
        other = other if isinstance(other, AddressSetView) else AddressSetView(other)
        out = []
        for a in self._ranges:
            for b in other._ranges:
                hit = a.intersection(b)
                if hit is not None:
                    out.append(hit)
        return AddressSetView(out)

    def union(self, other):
        other = other if isinstance(other, AddressSetView) else AddressSetView(other)
        return AddressSetView(self._ranges + other._ranges)

    def isEmpty(self):
        return not self._ranges

    def addresses(self):
        for rng in self._ranges:
            yield from range(int(rng.min_address), int(rng.max_address) + 1)

    __contains__ = contains
    __iter__ = addresses

    def __repr__(self):
        return "AddressSetView(%s)" % ", ".join(repr(r) for r in self._ranges)


# Ghidra FlowType names for the host InstrKind strings the broker
# sends in `instruction_at` ("kind": Debug-formatted InstrKind).
_FLOW_TYPE_BY_KIND = {
    "Call": "unconditional_call",
    "Jump": "unconditional_jump",
    "CondJump": "conditional_jump",
    "Ret": "terminator",
    "Nop": "fall_through",
    "Normal": "fall_through",
}


class Instruction:
    """One decoded instruction (subset of Ghidra's Instruction)."""

    def __init__(self, data, call=None):
        self._call = call or _default_call
        self._addr = Address(data["ea"])
        self._length = data.get("size", 0)
        self._mnemonic = data.get("mnem", "")
        self._disasm = data.get("disasm", "")
        self._operands = data.get("operands", "")
        raw = data.get("bytes") or b""
        self._bytes = bytes(raw)
        target = data.get("target")
        rip = data.get("rip_target")
        self._target = Address(target) if target is not None else None
        self._rip_target = Address(rip) if rip is not None else None
        self._comment = data.get("comment") or ""
        self._kind = data.get("kind", "")

    def getAddress(self):
        return self._addr

    def getLength(self):
        return self._length

    def getMnemonicString(self):
        return self._mnemonic

    getMnemonic = getMnemonicString

    def getDefaultOperandRepresentationList(self):
        text = self._operands.strip()
        return [p.strip() for p in text.split(",")] if text else []

    def getBytes(self):
        return self._bytes

    def getFlowAddress(self):
        """Branch/call target, or None (Ghidra: getFlowAddress).

        RIP-relative data targets are exposed separately; the host
        model has no reference list approaching Ghidra's.
        """
        return self._target

    def getFlows(self):
        """Flow targets as a list (Ghidra: ``Address[] getFlows()``)."""
        return [self._target] if self._target is not None else []

    def getFallThroughAddress(self):
        if not self._length:
            return None
        return Address(int(self._addr) + int(self._length))

    def getComment(self):
        return self._comment

    def setComment(self, comment, repeatable=False):
        """Set the host comment at this instruction via ``idc`` ``set_cmt``.

        The host has one comment slot per instruction, so ``repeatable``
        is ignored and plate/pre/post/EOL comments are the same slot.
        Returns ``True`` when the IDC host accepted the write and updates
        this object's cached comment; a fresh listing read sees the write
        because the broker applies it before returning.
        """
        text = str(comment)
        ok = bool(_idc_call(self._call, "set_cmt", int(self._addr), text))
        if ok:
            self._comment = text
        return ok

    def getFlowType(self):
        """Ghidra ``FlowType`` name for the host instruction kind.

        Mapping (host ``kind`` -> returned string): Call ->
        ``unconditional_call``, Jump -> ``unconditional_jump``,
        CondJump -> ``conditional_jump``, Ret -> ``terminator``,
        Nop/Normal/unknown -> ``fall_through``. The raw host kind
        stays available as :meth:`getKind` / ``.kind``.
        """
        return _FLOW_TYPE_BY_KIND.get(self._kind, "fall_through")

    def getKind(self):
        """Raw host kind string (``"Call"``/``"Normal"``/...), verbatim."""
        return self._kind

    # Pythonic attributes (PyGhidra exposes Java getters this way).
    address = property(lambda self: self._addr)
    mnemonic = property(lambda self: self._mnemonic)
    operands = property(lambda self: self._operands)
    length = property(lambda self: self._length)
    bytes = property(lambda self: self._bytes)
    target = property(lambda self: self._target)
    rip_target = property(lambda self: self._rip_target)
    kind = property(lambda self: self._kind)
    flow_type = property(getFlowType)

    def toString(self):
        return self._disasm

    def __str__(self):
        return self._disasm

    def __repr__(self):
        return "<Instruction %s %s>" % (self._addr, self._mnemonic)


class Variable:
    """One local/parameter variable name (subset of Ghidra ``Variable``).

    The broker payload carries debug local *names* only (no types,
    storage or ranges), so :meth:`getDataType` returns ``None`` for a
    debug local, and :meth:`getMinAddress`/:meth:`getMaxAddress` return
    ``None`` rather than inventing values. :class:`Parameter` overrides
    :meth:`getDataType` where the prototype parse supplies a type.
    """

    def __init__(self, name, function=None):
        self._name = str(name)
        self._function = function

    def getName(self):
        return self._name

    def getDataType(self):
        return None  # no type in the broker payload; see class docstring

    def getMinAddress(self):
        return None

    def getMaxAddress(self):
        return None

    name = property(getName)

    def __repr__(self):
        return "<Variable %s>" % (self._name,)


class Parameter(Variable):
    """One function parameter (subset of Ghidra ``Parameter``).

    Built from one ``params`` payload entry (``{"name", "type"}``,
    best-effort host parse of the prototype — see
    :meth:`Function.getParameters`); ``index`` is its position in
    that list. :meth:`getType` is the payload type string verbatim
    (``""`` when the parse found none, e.g. the ``...`` ellipsis entry);
    :meth:`getDataType` returns a :class:`DataType` with that name and
    the size resolved from broker ``structs`` or the parsed prototype
    (``None`` when the type string is empty).
    """

    def __init__(self, name, type_name="", index=0, function=None):
        super().__init__(name, function)
        self._type = str(type_name or "")
        self._index = int(index)
        self._data_type = None
        self._data_type_resolved = False

    def getDataType(self):
        if not self._type.strip():
            return None
        if not self._data_type_resolved:
            self._data_type_resolved = True
            call = getattr(self._function, "_call", None)
            self._data_type = _data_type_from_name(self._type, call)
        return self._data_type

    def getType(self):
        return self._type

    def getOrdinal(self):
        return self._index

    getIndex = getOrdinal

    type = property(getType)
    data_type = property(getDataType)
    index = property(getOrdinal)
    ordinal = property(getOrdinal)

    def __repr__(self):
        return "<Parameter %d %s %s>" % (self._index, self._type, self._name)


class Function:
    """Subset of Ghidra's ``Function`` interface."""

    def __init__(self, data, call=None):
        self._call = call or _default_call
        self._info = None  # lazily fetched `info` verb, for calling convention
        self._entry = Address(data["ea"])
        self._end = Address(data["end"])  # exclusive in the host model
        self._name = data.get("name", "")
        self._prototype = data.get("prototype", "") or data.get("signature", "")
        # Whole prototype verbatim (newer hosts send it again as
        # "signature"); fall back to "prototype" on older hosts, so
        # getSignature() never has to guess which key carried it.
        self._signature = data.get("signature", "") or self._prototype
        self._size = data.get("size", int(self._end) - int(self._entry))
        # Best-effort host-parsed {"name", "type"} entries; absent
        # below a host that does not expose them (older binaries).
        self._params = list(data.get("params") or [])
        # DWARF/PDB debug local names; absent below a host that does
        # not expose them in `function_json` (older binaries).
        self._debug_locals = list(data.get("debug_locals") or [])
        self._is_leaf = None  # cached on first isLeaf()

    def getEntryPoint(self):
        return self._entry

    def getName(self, *args):
        """Function name. The ignored `*args` accept Ghidra's
        true-name spelling (``getName(false)``): this host has no
        name spaces, so there is only the one name."""
        return self._name

    def setName(self, name, source=None):
        """Rename this function via ``idc`` ``set_name`` (host ``renames``).

        ``source`` is accepted for Ghidra's ``SourceType`` parameter and
        ignored (the host has one source). The broker applies the rename
        immediately, so later ``list_functions``/``names`` reads see it;
        this object's cached name is updated on success. Returns the
        host's bool result.
        """
        new_name = str(name)
        ok = bool(_idc_call(self._call, "set_name", int(self._entry), new_name))
        if ok:
            self._name = new_name
        return ok

    def getBody(self):
        """AddressSetView over [entry, end) as inclusive ranges.

        Ghidra address sets are inclusive, so the maximum is the
        host's exclusive ``end`` minus one; a zero-size function
        has an empty body.
        """
        body = AddressSetView()
        if int(self._end) > int(self._entry):
            body.addRange(self._entry, int(self._end) - 1)
        return body

    def getMinAddress(self):
        return self._entry

    def getMaxAddress(self):
        body = self.getBody()
        return body.getMaxAddress()

    def getPrototype(self):
        return self._prototype

    def getSignature(self):
        """The payload ``signature`` verbatim when non-empty.

        Falls back to ``"<name>()"`` when both ``signature`` and
        ``prototype`` are empty — a synthesised label, not a
        recovered signature.
        """
        signature = self._signature or self._prototype
        return signature if signature else "%s()" % (self._name,)

    def getParameters(self):
        """Parameters from the payload ``params`` list.

        Each entry becomes a :class:`Parameter` (name/type/index
        from the host's best-effort prototype parse — see
        ``prototype_params`` in the Rust host; function-pointer and
        macro parameters may misparse there). ``[]`` when the
        payload carries no ``params`` (older binary, empty
        prototype, or a parameterless signature).
        """
        params = []
        for index, entry in enumerate(self._params):
            if isinstance(entry, Parameter):
                params.append(entry)
            elif isinstance(entry, dict):
                params.append(
                    Parameter(
                        entry.get("name", ""),
                        entry.get("type", ""),
                        index,
                        self,
                    )
                )
        return params

    def getLocalVariables(self):
        """Debug locals as :class:`Variable` objects (names only).

        ``[]`` when the host exposes no ``debug_locals`` for this
        function (no DWARF/PDB names, or an older binary).
        """
        return [Variable(name, self) for name in self._debug_locals]

    def getCallingConventionName(self):
        """DB-wide calling convention from the ``info`` verb, or None.

        The broker exposes one convention for the whole database
        (``info.calling_convention``), not a per-function one, so
        every function reports the same value; ``None`` when the
        host does not know one.
        """
        if self._info is None:
            try:
                self._info = self._call("info") or {}
            except Exception:
                self._info = {}
        return self._info.get("calling_convention")

    def getCallingConvention(self):
        """Same string-or-None as :meth:`getCallingConventionName`
        (Ghidra returns a ``CallingConvention`` object; none exists
        here)."""
        return self.getCallingConventionName()

    # -- predicates: only where the payload carries the datum ------
    def isThunk(self):
        """False: the payload has no thunk flag, and single-jump
        bodies are not necessarily thunks. Documented constant,
        not a computed guess."""
        return False

    def isExternal(self):
        """False: every listed function is in-image. Imports are
        modelled separately (see ExternalManager), not as
        external functions."""
        return False

    def isLeaf(self):
        """True when no instruction in the body is a call.

        Computed from the listing (``heads`` + ``instruction_at``
        kinds) and cached. Vacuously True for an empty body.
        """
        if self._is_leaf is None:
            leaf = True
            for ea in self._call("heads", int(self._entry), int(self._end)):
                data = self._call("instruction_at", int(ea))
                if data and data.get("kind") == "Call":
                    leaf = False
                    break
            self._is_leaf = leaf
        return self._is_leaf

    def isVariadic(self):
        """True when the payload prototype contains ``...``."""
        return "..." in self._prototype

    isVarArgs = isVariadic

    # Pythonic attributes.
    entry_point = property(lambda self: self._entry)
    end = property(lambda self: self._end)
    name = property(lambda self: self._name)
    prototype = property(lambda self: self._prototype)
    signature = property(lambda self: self._signature or self._prototype)
    size = property(lambda self: self._size)

    def __str__(self):
        return self._name

    def __repr__(self):
        return "<Function %s @ %s>" % (self._name, self._entry)


def _as_address_set(arg):
    """AddressSetView for a range/address/iterable argument, or None
    when `arg` is not address-set-like (e.g. the forward bool)."""
    if isinstance(arg, (AddressSetView, AddressRange, Address)):
        return AddressSetView(arg)
    if isinstance(arg, (list, tuple, set, frozenset)):
        return AddressSetView(arg)
    return None


class FunctionManager:
    """Subset of Ghidra's ``FunctionManager``."""

    def __init__(self, call=None):
        self._call = call or _default_call

    def _all(self):
        return [Function(data, self._call) for data in self._call("list_functions")]

    def getFunctions(self, *args, forward=True):
        """All functions as a list (Ghidra: FunctionIterator).

        Accepted forms (Ghidra overloads, materialised as a list):

        - ``getFunctions()`` / ``getFunctions(bool)``: every
          function, address order (``False`` reverses — the host
          list is sorted, so reversal is exact, not a guess).
        - ``getFunctions(address_set)``: functions whose body
          ``[entry, end)`` intersects the set (an ``Address``,
          ``AddressRange``, ``AddressSetView``, or an iterable of
          addresses/ranges/``(min, max)`` pairs).
        - ``getFunctions(Address, bool)``: functions at-or-after
          the address (forward) or at-or-before it (backward),
          Ghidra's starting-point overload.
        """
        funcs = self._all()
        rest = []
        for arg in args:
            if isinstance(arg, bool):
                forward = arg
            else:
                rest.append(arg)
        if rest and isinstance(rest[0], Address) and len(args) >= 2:
            start = int(rest[0])
            funcs = (
                [f for f in funcs if int(f.entry_point) >= start]
                if forward
                else [f for f in funcs if int(f.entry_point) <= start]
            )
        elif rest:
            view = _as_address_set(rest[0])
            if view is None:
                raise TypeError(
                    "FunctionManager.getFunctions: %r is not an address, "
                    "range, set, or iterable of them" % (rest[0],)
                )
            funcs = [f for f in funcs if not f.getBody().isEmpty() and view.intersects(f.getBody())]
        return funcs if forward else funcs[::-1]

    def getFunctionAt(self, addr):
        """Function whose *entry point* is exactly `addr`, else None.

        EXACT match over ``list_functions`` — unlike Ghidra-script
        folklore this never returns a merely-containing function;
        use :meth:`getFunctionContaining` for that.
        """
        target = _ea(addr)
        for func in self._all():
            if int(func.entry_point) == target:
                return func
        return None

    def getFunctionContaining(self, addr):
        """Function whose body contains `addr`, via the host
        ``function_at`` verb (the host's containing lookup)."""
        data = self._call("function_at", _ea(addr))
        return Function(data, self._call) if data else None

    def getFunctionCount(self):
        return len(self._call("list_functions"))

    def __iter__(self):
        return iter(self.getFunctions())

    def __len__(self):
        return self.getFunctionCount()


class Listing:
    """Subset of Ghidra's ``Listing``: instructions only."""

    def __init__(self, call=None):
        self._call = call or _default_call

    def getInstructionAt(self, addr):
        """Instruction starting exactly at `addr`, else None."""
        data = self._call("instruction_at", _ea(addr))
        return Instruction(data, self._call) if data else None

    def setComment(self, addr, comment, repeatable=False):
        """Set the host comment at `addr` via ``idc`` ``set_cmt``.

        `addr` may be an Address/int/Function/Symbol/Instruction. The
        host keeps one comment slot per instruction, so `repeatable` is
        ignored; returns the host's bool result. The comment is applied
        to the database before the broker call returns, so subsequent
        ``instruction_at`` reads see it.
        """
        ok = bool(_idc_call(self._call, "set_cmt", _ea(addr), str(comment)))
        if ok and isinstance(addr, Instruction):
            addr._comment = str(comment)
        return ok

    def getInstructionContaining(self, addr):
        """Instruction covering `addr` (head <= addr < head+length).

        The host ``instruction_at`` is exact-only, so this finds
        the greatest head at-or-before `addr` via ``heads`` and
        checks the address lies within that instruction.
        """
        target = _ea(addr)
        heads = self._call("heads", 0, target + 1)
        candidates = [ea for ea in heads if ea <= target]
        if not candidates:
            return None
        ins = self.getInstructionAt(max(candidates))
        if ins is not None and int(ins.address) <= target < int(ins.address) + ins.length:
            return ins
        return None

    def getInstructions(self, start=None, end=None):
        """Instructions in [start, end); unbounded when omitted.

        Materialised list (Ghidra returns a lazy InstructionIterator).
        """
        start_ea = 0 if start is None else _ea(start)
        end_ea = 0 if end is None else _ea(end)  # host: 0 == unbounded
        out = []
        for ea in self._call("heads", start_ea, end_ea):
            ins = self.getInstructionAt(ea)
            if ins is not None:
                out.append(ins)
        return out

    def getInstructionsInFunction(self, function):
        entry = _ea(function)
        func = function if isinstance(function, Function) else self._func(entry)
        if func is None:
            return []
        return self.getInstructions(func.entry_point, func.end)

    # Alias spelling used by some scripts.
    instructions = getInstructions

    def _func(self, ea):
        data = self._call("function_at", ea)
        return Function(data, self._call) if data else None


class MemoryBlock:
    """Subset of Ghidra's ``MemoryBlock`` (one host segment)."""

    def __init__(self, data, call=None):
        self._call = call or _default_call
        self._name = data.get("name", "")
        self._start = Address(data["ea"])
        self._end = Address(data["end"])  # exclusive in the host model
        self._size = data.get("size", int(self._end) - int(self._start))
        self._executable = bool(data.get("executable", False))
        self._writable = bool(data.get("writable", False))

    def getName(self):
        return self._name

    def getStart(self):
        return self._start

    def getEnd(self):
        return self._end

    def getSize(self):
        return self._size

    def isExecutable(self):
        return self._executable

    def isWritable(self):
        return self._writable

    def isReadable(self):
        """True: host segments are always readable (see the ``perm``
        bit in ``segment_json`` — READ is unconditional)."""
        return True

    def isInitialized(self):
        """True: every host segment carries its file bytes."""
        return True

    def getBytes(self, addr, buf_or_length):
        """Read bytes at `addr`.

        Ghidra-style fill form: ``getBytes(addr, bytearray)`` fills
        the buffer in place and returns the count written. Legacy
        shim form: ``getBytes(addr, length:int)`` returns ``bytes``.
        """
        if isinstance(buf_or_length, (bytearray, memoryview)):
            view = memoryview(buf_or_length)
            data = self._read(addr, len(view))
            view[: len(data)] = data
            return len(data)
        return self._read(addr, int(buf_or_length))

    def _read(self, addr, length):
        result = self._call("read_bytes", _ea(addr), int(length))
        if not result.get("exists"):
            return b""
        return bytes(result.get("data") or b"")

    name = property(lambda self: self._name)
    start = property(lambda self: self._start)
    end = property(lambda self: self._end)
    size = property(lambda self: self._size)

    def __repr__(self):
        return "<MemoryBlock %s %s-%s>" % (self._name, self._start, self._end)


class Memory:
    """Subset of Ghidra's ``Memory``."""

    def __init__(self, call=None):
        self._call = call or _default_call

    def getBlocks(self):
        return [MemoryBlock(seg, self._call) for seg in self._call("segments")]

    # PyGhidraBasics.py uses `currentProgram.memory.blocks`.
    blocks = property(getBlocks)

    def getBlock(self, name_or_addr):
        """Block by name (str) or containing `name_or_addr` address
        (Ghidra ``getBlock(Address)``, via the ``segment_at`` verb)."""
        if isinstance(name_or_addr, str):
            for block in self.getBlocks():
                if block.name == name_or_addr:
                    return block
            return None
        data = self._call("segment_at", _ea(name_or_addr))
        return MemoryBlock(data, self._call) if data else None

    def _read(self, addr, length):
        result = self._call("read_bytes", _ea(addr), int(length))
        if not result.get("exists"):
            return b""
        return bytes(result.get("data") or b"")

    def getByte(self, addr):
        data = self.getBytes(addr, 1)
        return data[0] if data else 0

    def getBytes(self, addr, buf_or_length):
        """Read bytes at `addr`.

        Ghidra fill form: ``getBytes(addr, bytearray)`` fills the
        buffer in place and returns the count written; length form:
        ``getBytes(addr, length:int)`` returns ``bytes``.
        """
        if isinstance(buf_or_length, (bytearray, memoryview)):
            view = memoryview(buf_or_length)
            data = self._read(addr, len(view))
            view[: len(data)] = data
            return len(data)
        return self._read(addr, int(buf_or_length))

    def readBytes(self, addr, dest, dest_offset=0, length=None):
        """Ghidra ``readBytes(addr, buf, offset, length)``: fill
        `dest` (bytearray/memoryview) at `dest_offset`, return the
        count written."""
        view = memoryview(dest)
        if length is None:
            length = len(view) - int(dest_offset)
        data = self._read(addr, int(length))
        view[int(dest_offset) : int(dest_offset) + len(data)] = data
        return len(data)


class Symbol:
    """One named location (subset of Ghidra ``Symbol``).

    ``symbol_type`` is derived by cross-referencing the ``names``
    verb against ``list_functions``/``imports``: ``"function"``,
    ``"import"``, else ``"data"``. The ``names`` verb dedups by
    address, so there is no primary/secondary distinction to
    report beyond the single symbol per address.
    """

    def __init__(self, name, address, symbol_type="data"):
        self._name = str(name)
        self._address = Address(address)
        self._type = symbol_type

    def getName(self):
        return self._name

    def getAddress(self):
        return self._address

    def getSymbolType(self):
        return self._type

    def isPrimary(self):
        return True  # one symbol per address in this model; see docstring

    name = property(getName)
    address = property(getAddress)
    symbol_type = property(getSymbolType)

    def __repr__(self):
        return "<Symbol %s @ %s (%s)>" % (self._name, self._address, self._type)


class SymbolTable:
    """Subset of Ghidra's ``SymbolTable`` over the ``names`` verb.

    No namespaces, libraries or secondary labels exist in the host
    model. Symbols are rebuilt from the broker per call (no cache), so
    a rename or ``createLabel`` earlier in the script is visible to a
    later lookup.
    """

    def __init__(self, call=None):
        self._call = call or _default_call

    def _all_symbols(self):
        func_addrs = {
            int(f["ea"]) for f in self._call("list_functions") or []
        }
        import_addrs = {
            int(i["ea"])
            for i in self._call("imports") or []
            if i.get("ea") is not None
        }
        out = []
        for row in self._call("names") or []:
            ea = int(row["ea"])
            kind = (
                "function"
                if ea in func_addrs
                else "import"
                if ea in import_addrs
                else "data"
            )
            out.append(Symbol(row.get("name", ""), ea, kind))
        return out

    def getAllSymbols(self):
        """Every symbol from the ``names`` verb, in address order."""
        return self._all_symbols()

    def getSymbols(self, name=None):
        """All symbols, or only those named `name` when given."""
        symbols = self._all_symbols()
        if name is not None:
            symbols = [s for s in symbols if s.name == name]
        return list(symbols)

    def getSymbol(self, name):
        """First symbol with exactly this name, else None."""
        for symbol in self._all_symbols():
            if symbol.name == name:
                return symbol
        return None

    def getPrimarySymbol(self, addr):
        """The (single) symbol at `addr`, else None."""
        target = _ea(addr)
        for symbol in self._all_symbols():
            if int(symbol.address) == target:
                return symbol
        return None

    getSymbolAt = getPrimarySymbol

    def createLabel(self, addr, name, source=None):
        """Create/rename the label at `addr` via ``idc`` ``set_name``.

        ``source`` is accepted for Ghidra's ``SourceType`` and ignored.
        Because the host has one name per address, calling this on a
        function entry renames that function; elsewhere it creates or
        renames the data symbol there. Returns the resulting
        :class:`Symbol`, or ``None`` when the host rejects the write.
        """
        ea = _ea(addr)
        ok = bool(_idc_call(self._call, "set_name", ea, str(name)))
        if not ok:
            return None
        for symbol in self._all_symbols():
            if int(symbol.address) == ea:
                return symbol
        return None


class Reference:
    """One cross-reference (subset of Ghidra ``Reference``).

    ``type`` is the Ghidra ``RefType`` name mapped from the host
    xref type code (``xrefs_to``/``xrefs_from`` payloads; the codes
    are IDA's, per ``python_host.rs``): 17 CALL, 19 JUMP,
    18 CONDITIONAL_JUMP, 20 FLOW, 3 DATA. Those verbs send only
    ``frm``/``to``/``type``/``iscode`` (no instruction ``kind``), so
    there is no further kind-based mapping to add; extra ``add_cref``
    codes outside the table render as ``"UNKNOWN(<code>)"`` rather
    than guessing. The operand index is not modelled by the host and
    reports 0.
    """

    _TYPE_NAMES = {
        17: "CALL",
        19: "JUMP",
        18: "CONDITIONAL_JUMP",
        20: "FLOW",
        3: "DATA",
    }

    def __init__(self, data):
        self._from = Address(data["frm"])
        self._to = Address(data["to"])
        self._type_code = data.get("type")
        self._is_code = bool(data.get("iscode", False))

    def getFromAddress(self):
        return self._from

    def getToAddress(self):
        return self._to

    def getType(self):
        return self._TYPE_NAMES.get(
            self._type_code, "UNKNOWN(%r)" % (self._type_code,)
        )

    def getSource(self):
        """``"ANALYZED"``: the only provenance this host models is
        its own loader/analysis pass, which produced every xref."""
        return "ANALYZED"

    def getOperandIndex(self):
        return 0  # not modelled by the host; see class docstring

    def isCode(self):
        return self._is_code

    from_address = property(getFromAddress)
    to_address = property(getToAddress)
    fromAddress = property(getFromAddress)
    toAddress = property(getToAddress)
    type = property(getType)
    source = property(getSource)

    def __repr__(self):
        return "<Reference %s -> %s %s>" % (self._from, self._to, self.getType())


class ReferenceManager:
    """Subset of Ghidra's ``ReferenceManager`` (``xrefs_to``/``xrefs_from``)."""

    def __init__(self, call=None):
        self._call = call or _default_call

    def getReferencesTo(self, addr):
        return [Reference(row) for row in self._call("xrefs_to", _ea(addr)) or []]

    def getReferencesFrom(self, addr):
        return [Reference(row) for row in self._call("xrefs_from", _ea(addr)) or []]


class ExternalLocation:
    """One imported location (subset of Ghidra ``ExternalLocation``)."""

    def __init__(self, name, address=None):
        self._name = str(name)
        self._address = Address(address) if address is not None else None

    def getName(self):
        return self._name

    def getAddress(self):
        return self._address

    name = property(getName)
    address = property(getAddress)

    def __repr__(self):
        return "<ExternalLocation %s @ %s>" % (self._name, self._address)


class ExternalManager:
    """Subset of Ghidra's ``ExternalManager`` over the ``imports`` verb.

    The host import records (``model::Import`` and the broker
    ``imports`` payload) carry only ``name`` and ``ea`` — no library
    or module field — so :meth:`getExternalLibraries` is honestly
    empty, :meth:`getExternalLibrary` returns ``None``, and locations
    keep the import name verbatim.
    """

    def __init__(self, call=None):
        self._call = call or _default_call

    def getExternalLocations(self, name=None):
        """External locations from ``imports``, optionally filtered
        to an exact import name."""
        out = []
        for row in self._call("imports") or []:
            if name is not None and row.get("name") != name:
                continue
            out.append(ExternalLocation(row.get("name", ""), row.get("ea")))
        return out

    def getExternalLibrary(self, name):
        """``None``: import payloads carry no library field, so no
        library object with this name can be represented."""
        return None

    def getExternalLibraries(self):
        """``[]``: import payloads carry no library field."""
        return []


_TYPE_SIZES = {
    "void": 0,
    "bool": 1,
    "_Bool": 1,
    "char": 1,
    "signed char": 1,
    "unsigned char": 1,
    "int8_t": 1,
    "uint8_t": 1,
    "byte": 1,
    "short": 2,
    "short int": 2,
    "signed short": 2,
    "signed short int": 2,
    "unsigned short": 2,
    "unsigned short int": 2,
    "int16_t": 2,
    "uint16_t": 2,
    "int": 4,
    "signed": 4,
    "signed int": 4,
    "unsigned": 4,
    "unsigned int": 4,
    "int32_t": 4,
    "uint32_t": 4,
    "float": 4,
    "long long": 8,
    "long long int": 8,
    "signed long long": 8,
    "signed long long int": 8,
    "unsigned long long": 8,
    "unsigned long long int": 8,
    "int64_t": 8,
    "uint64_t": 8,
    "double": 8,
    "long double": 16,
}
_POINTER_SIZED_TYPES = {
    "long",
    "long int",
    "signed long",
    "signed long int",
    "unsigned long",
    "unsigned long int",
    "size_t",
    "ssize_t",
    "ptrdiff_t",
    "intptr_t",
    "uintptr_t",
}
_TYPE_QUALIFIERS = ("const", "volatile", "restrict")
_ARRAY_SUFFIX_RE = _re.compile(r"^(.*?)\s*\[\s*(\d*)\s*\]$")


def _strip_type_qualifiers(type_name):
    tokens = str(type_name or "").split()
    while tokens and tokens[0] in _TYPE_QUALIFIERS:
        tokens.pop(0)
    while tokens and tokens[-1] in _TYPE_QUALIFIERS:
        tokens.pop()
    return " ".join(tokens)


def _pointer_width(call):
    if call is None:
        return 0
    try:
        info = call("info") or {}
    except Exception:
        return 0
    target = ("%s %s" % (info.get("arch", ""), info.get("isa", ""))).lower()
    if "64" in target:
        return 8
    if "32" in target or "wasm" in target or "webassembly" in target:
        return 4
    for token in ("i386", "i686", "arm", "mips", "riscv32", "powerpc"):
        if token in target:
            return 4
    return 0


def _find_struct(candidates, call, structs):
    if structs is None:
        if call is None:
            return None
        try:
            structs = call("structs") or []
        except Exception:
            return None
    for row in structs:
        if isinstance(row, dict) and row.get("name") in candidates:
            return row
    return None


def _type_size(type_name, call, structs):
    name = " ".join(str(type_name or "").split())
    if not name:
        return 0, None
    match = _ARRAY_SUFFIX_RE.match(name)
    if match:
        count = match.group(2)
        if not count:
            return 0, None
        base_size, _ = _type_size(match.group(1).strip(), call, structs)
        return base_size * int(count), None
    if "*" in name:
        return _pointer_width(call), None
    key = _strip_type_qualifiers(name)
    if key in _TYPE_SIZES:
        return _TYPE_SIZES[key], None
    if key in _POINTER_SIZED_TYPES:
        return _pointer_width(call), None
    row = _find_struct([key, name], call, structs)
    if row is not None:
        try:
            return int(row.get("size", 0)), row
        except (TypeError, ValueError):
            return 0, row
    return 0, None


def _data_type_from_name(type_name, call=None, structs=None):
    raw = " ".join(str(type_name or "").split())
    if not raw:
        return None
    size, row = _type_size(raw, call, structs)
    if row is not None:
        return DataType(row)
    return DataType(raw, size)


class DataType:
    """One local struct or simple type (subset of Ghidra ``DataType``).

    Construct from a ``structs`` payload dict (id/name/size/members) or
    from a plain name and size, as ``Parameter.getDataType`` does for
    prototype-parsed primitive, pointer and array types. ``getLength()``
    is ``0`` when the size could not be determined (unknown typedef or
    unknown target pointer width) rather than a guessed number.
    """

    def __init__(self, data=None, size=0):
        if isinstance(data, dict):
            self._id = data.get("id")
            self._name = data.get("name", "")
            self._size = data.get("size", 0)
            self._members = list(data.get("members") or [])
        else:
            self._id = None
            self._name = "" if data is None else str(data)
            self._size = int(size or 0)
            self._members = []

    def getName(self):
        return self._name

    def getLength(self):
        return self._size

    def getSize(self):
        return self._size

    def getComponents(self):
        """Member dicts verbatim from the broker (name/offset/type/size)."""
        return list(self._members)

    name = property(getName)
    length = property(getLength)
    size = property(getLength)

    def __repr__(self):
        return "<DataType %s (%d bytes)>" % (self._name, self._size)


class DataTypeManager:
    """Subset of Ghidra's ``DataTypeManager`` over the ``structs`` verb."""

    def __init__(self, call=None):
        self._call = call or _default_call

    def getAllDataTypes(self):
        return [DataType(row) for row in self._call("structs") or []]

    def getDataType(self, name):
        for dtype in self.getAllDataTypes():
            if dtype.name == name:
                return dtype
        return None


class _AddressFactory:
    def __init__(self, program):
        self._program = program

    def getAddress(self, *args):
        """``getAddress(offset)`` or ``getAddress(space, offset)``.

        `offset` may be an int or a ``"0x..."`` string. A space
        other than the host's single ``"ram"`` space raises
        ``NotImplementedError`` rather than being flattened.
        """
        space = None
        offset = 0
        if len(args) == 1:
            offset = args[0]
        elif len(args) == 2:
            space, offset = args
            space = _coerce_space(space)
            if space != DEFAULT_ADDRESS_SPACE:
                raise NotImplementedError(
                    "AddressFactory.getAddress: address space %r does not "
                    "exist in this host (single flat 'ram' space)" % (space,)
                )
        else:
            raise TypeError("AddressFactory.getAddress takes 1 or 2 arguments")
        if isinstance(offset, str):
            offset = int(offset, 0)
        return Address(offset, space)

    def getDefaultAddressSpace(self):
        return DEFAULT_ADDRESS_SPACE

    def getAllAddressSpaces(self):
        return [DEFAULT_ADDRESS_SPACE]

    def getMemorySpace(self, name):
        space = _coerce_space(name)
        if space != DEFAULT_ADDRESS_SPACE:
            raise NotImplementedError(
                "AddressFactory.getMemorySpace: no address space %r in "
                "this host (single flat 'ram' space)" % (str(name),)
            )
        return space


class Program:
    """Subset of Ghidra's ``Program`` over the one loaded database.

    Constructing a Program performs no broker call; ``info`` is
    fetched lazily and cached. Inject ``call`` (and optionally a
    pre-fetched ``info`` dict) to run against a stub transport.
    """

    def __init__(self, call=None, info=None):
        self._call = call or _default_call
        self._info = info
        self._function_manager = FunctionManager(self._call)
        self._listing = Listing(self._call)
        self._memory = Memory(self._call)
        self._symbol_table = SymbolTable(self._call)
        self._reference_manager = ReferenceManager(self._call)
        self._external_manager = ExternalManager(self._call)
        self._data_type_manager = DataTypeManager(self._call)
        self._address_factory = _AddressFactory(self)
        self._transaction_counter = 0

    # -- info ------------------------------------------------------
    def _info_dict(self):
        if self._info is None:
            self._info = self._call("info") or {}
        return self._info

    def getName(self):
        info = self._info_dict()
        return info.get("title") or info.get("input_path", "").rsplit("/", 1)[-1]

    def getEntryPoint(self):
        return Address(self._info_dict().get("entry", 0))

    def getMinAddress(self):
        return Address(self._info_dict().get("min_ea", 0))

    def getMaxAddress(self):
        return Address(self._info_dict().get("max_ea", 0))

    def getLanguageID(self):
        info = self._info_dict()
        return "%s:%s" % (info.get("arch", ""), info.get("isa", ""))

    def getExecutablePath(self):
        return self._info_dict().get("input_path", "")

    def getCallingConventionName(self):
        """DB-wide convention from ``info`` (may be ``None``)."""
        return self._info_dict().get("calling_convention")

    getCallingConvention = getCallingConventionName

    def getCompilerSpecID(self):
        """Compiler string from ``info`` (may be ``None``)."""
        return self._info_dict().get("compiler")

    getCompilerSpec = getCompilerSpecID

    # Pythonic attribute spellings (PyGhidra auto-getters).
    name = property(getName)
    entry_point = property(getEntryPoint)
    min_address = property(getMinAddress)
    max_address = property(getMaxAddress)
    executable_path = property(getExecutablePath)
    language_id = property(getLanguageID)

    # -- managers ----------------------------------------------------
    def getFunctionManager(self):
        return self._function_manager

    def getListing(self):
        return self._listing

    def getMemory(self):
        return self._memory

    getMemoryMap = getMemory

    def getSymbolTable(self):
        return self._symbol_table

    def getReferenceManager(self):
        return self._reference_manager

    def getExternalManager(self):
        return self._external_manager

    def getDataTypeManager(self):
        return self._data_type_manager

    @property
    def memory(self):
        return self._memory

    @property
    def listing(self):
        return self._listing

    @property
    def function_manager(self):
        return self._function_manager

    @property
    def symbol_table(self):
        return self._symbol_table

    @property
    def reference_manager(self):
        return self._reference_manager

    def getAddressFactory(self):
        return self._address_factory

    def setComment(self, addr, comment, repeatable=False):
        """Set the host comment at `addr` via the listing's ``idc`` write.

        Same single-slot semantics as :meth:`Listing.setComment`
        (``repeatable`` ignored, returns the host's bool result).
        """
        return self._listing.setComment(addr, comment, repeatable)

    # -- transactions -------------------------------------------------
    def startTransaction(self, description=""):
        """Begin a (no-op) transaction; returns an int token.

        Honest no-op: broker mutations apply immediately to the
        in-memory database, so there is nothing to commit or roll
        back. Exists so transaction-shaped scripts run as written.
        """
        self._transaction_counter += 1
        return self._transaction_counter

    def endTransaction(self, token, commit=True):
        """End a transaction from :meth:`startTransaction`.

        ``commit=False`` cannot undo anything (changes already
        applied via the broker) and warns; it never silently
        pretends a rollback happened.
        """
        if not commit:
            _warnings.warn(
                "Program.endTransaction(commit=False): broker mutations "
                "are immediate in this host — nothing was rolled back",
                UserWarning,
                stacklevel=2,
            )
        return True

    def transaction(self, description=""):
        """``with program.transaction("msg"):`` — see
        :func:`ghidra.taskmonitor.transaction` for the semantics."""
        return _transaction_cm(self, description)

    # -- lifecycle ---------------------------------------------------
    def release(self, consumer=None):
        """No-op: the database lives in the host process, not a
        ref-counted DomainObject. Exists so consume/release style
        scripts do not crash for lifecycle reasons."""
        return None

    close = release

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def __repr__(self):
        try:
            name = self.getName()
        except Exception:
            name = "?"
        return "<Program %s>" % (name,)
