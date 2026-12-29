"""Subset of Ghidra's ``GhidraScript`` base class.

Real GhidraScript (Java) and PyGhidra scripts run with an injected
``currentProgram`` global; subclasses override ``run()``. Here
there is no script runner distinct from ``--python`` itself, so
this base class only carries that state for scripts written in
the subclass style::

    class ListFuncs(GhidraScript):
        def run(self):
            for f in self.currentProgram.getFunctionManager().getFunctions():
                print(f.getName())

    ListFuncs().run()

Helpers delegate to the program/managers (``toAddr``, ``getState``,
transactions, logging over the broker ``msg`` verb). The ``ask*``
dialog helpers raise ``NotImplementedError``: a headless broker
has no UI to ask through, and faking a dialog answer would be a
silent wrong result.
"""

from .listing import Address, Program
from .taskmonitor import TaskMonitor


class GhidraScript:
    def __init__(self, program=None):
        self.currentProgram = program if program is not None else Program()
        # Ghidra also exposes these; keep the common secondary one.
        # `state` is the Program itself (there is no separate
        # GhidraState object in this host).
        self.state = self.currentProgram
        self.monitor = TaskMonitor()

    def getCurrentProgram(self):
        return self.currentProgram

    def getProgram(self):
        return self.currentProgram

    def getState(self):
        """The shim's GhidraState stand-in: the Program itself."""
        return self.currentProgram

    def getMonitor(self):
        return self.monitor

    def getFunctionManager(self):
        return self.currentProgram.getFunctionManager()

    def getListing(self):
        return self.currentProgram.getListing()

    def getMemory(self):
        return self.currentProgram.getMemory()

    def getSymbolTable(self):
        return self.currentProgram.getSymbolTable()

    def getReferenceManager(self):
        return self.currentProgram.getReferenceManager()

    def getExternalManager(self):
        return self.currentProgram.getExternalManager()

    def getDataTypeManager(self):
        return self.currentProgram.getDataTypeManager()

    def getAddressFactory(self):
        return self.currentProgram.getAddressFactory()

    def getName(self):
        return self.currentProgram.getName()

    def getEntryPoint(self):
        return self.currentProgram.getEntryPoint()

    def getMinAddress(self):
        return self.currentProgram.getMinAddress()

    def getMaxAddress(self):
        return self.currentProgram.getMaxAddress()

    def getLanguageID(self):
        return self.currentProgram.getLanguageID()

    def getFunctionAt(self, addr):
        return self.currentProgram.getFunctionManager().getFunctionAt(addr)

    def getFunctionContaining(self, addr):
        return self.currentProgram.getFunctionManager().getFunctionContaining(addr)

    def getFunctions(self):
        return self.currentProgram.getFunctionManager().getFunctions()

    def getInstructionAt(self, addr):
        return self.currentProgram.getListing().getInstructionAt(addr)

    def getInstructionContaining(self, addr):
        return self.currentProgram.getListing().getInstructionContaining(addr)

    def getInstructions(self, start=None, end=None):
        return self.currentProgram.getListing().getInstructions(start, end)

    def getSymbols(self, name=None):
        return self.currentProgram.getSymbolTable().getSymbols(name)

    def getAllSymbols(self):
        return self.currentProgram.getSymbolTable().getAllSymbols()

    def getSymbol(self, name):
        return self.currentProgram.getSymbolTable().getSymbol(name)

    def getPrimarySymbol(self, addr):
        return self.currentProgram.getSymbolTable().getPrimarySymbol(addr)

    def getGlobalSymbols(self):
        return self.currentProgram.getSymbolTable().getSymbols()

    def getDataTypes(self):
        return self.currentProgram.getDataTypeManager().getAllDataTypes()

    def getDataType(self, name):
        return self.currentProgram.getDataTypeManager().getDataType(name)

    def getReferencesTo(self, addr):
        return self.currentProgram.getReferenceManager().getReferencesTo(addr)

    def getReferencesFrom(self, addr):
        return self.currentProgram.getReferenceManager().getReferencesFrom(addr)

    def getExternalLocations(self, name=None):
        return self.currentProgram.getExternalManager().getExternalLocations(name)

    def getExternalLibraries(self):
        return self.currentProgram.getExternalManager().getExternalLibraries()

    def getBlocks(self):
        return self.currentProgram.getMemory().getBlocks()

    def getBlock(self, name_or_addr):
        return self.currentProgram.getMemory().getBlock(name_or_addr)

    def getByte(self, addr):
        return self.currentProgram.getMemory().getByte(addr)

    def getBytes(self, addr, buf_or_length):
        return self.currentProgram.getMemory().getBytes(addr, buf_or_length)

    def setComment(self, addr, comment, repeatable=False):
        return self.currentProgram.getListing().setComment(addr, comment, repeatable)

    def setPlateComment(self, addr, comment):
        return self.setComment(addr, comment)

    def setPreComment(self, addr, comment):
        return self.setComment(addr, comment)

    def setPostComment(self, addr, comment):
        return self.setComment(addr, comment)

    def setEOLComment(self, addr, comment):
        return self.setComment(addr, comment)

    def createLabel(self, addr, name, source=None):
        return self.currentProgram.getSymbolTable().createLabel(addr, name, source)

    def removeLabel(self, *args):
        raise NotImplementedError(
            "GhidraScript.removeLabel: the host has no label-deletion "
            "operation (names are one per address; createLabel/set_name "
            "can rename but not remove one)"
        )

    def toAddr(self, offset):
        """GhidraScript ``toAddr(long)`` -> ``Address`` in the default space."""
        return Address(offset)

    def startTransaction(self, description=""):
        return self.currentProgram.startTransaction(description)

    def endTransaction(self, token, commit=True):
        return self.currentProgram.endTransaction(token, commit)

    # -- output -----------------------------------------------------
    def log(self, message):
        """GhidraScript ``log(msg)`` over the broker ``msg`` verb
        (host prints it verbatim)."""
        call = getattr(self.currentProgram, "_call", None)
        if call is None:
            print(message)
        else:
            call("msg", str(message))

    def println(self, message=""):
        """GhidraScript ``println(msg)`` -> stdout (broker-routed
        under ``--python``)."""
        print(message)

    # -- dialogs: headless, so they raise instead of faking ---------
    def _ask_unsupported(self, helper):
        raise NotImplementedError(
            "GhidraScript.%s: this host runs headless under the "
            "--python broker and has no dialog UI; obtain the value "
            "from the script's own arguments/environment instead" % helper
        )

    def askString(self, *args):
        self._ask_unsupported("askString")

    def askYesNo(self, *args):
        self._ask_unsupported("askYesNo")

    def askChoice(self, *args):
        self._ask_unsupported("askChoice")

    def askFile(self, *args):
        self._ask_unsupported("askFile")

    def run(self):
        raise NotImplementedError(
            "GhidraScript.run: subclass and override run() "
            "(there is no separate script runner; --python is the runner)"
        )

    def __call__(self):
        return self.run()
