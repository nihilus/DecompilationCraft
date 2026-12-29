"""Subset of Ghidra's ``FlatProgramAPI`` convenience wrapper."""

from .listing import Program
from .taskmonitor import TaskMonitor


class FlatProgramAPI:
    """Thin convenience layer over a Program (subset).

    Every getter delegates to the wrapped program's managers; the
    transaction helpers delegate to ``Program``'s documented
    no-op transactions. ``runScript`` has no equivalent runner
    here (``--python SCRIPT`` already is the runner) and raises
    informatively instead of pretending to execute anything.
    """

    def __init__(self, program=None):
        self.currentProgram = program if program is not None else Program()
        self.program = self.currentProgram
        self.monitor = TaskMonitor()

    def getCurrentProgram(self):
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

    def getFunctionContaining(self, addr):
        return self.getFunctionManager().getFunctionContaining(addr)

    def getFunctionAt(self, addr):
        return self.getFunctionManager().getFunctionAt(addr)

    def getFunctions(self):
        return self.getFunctionManager().getFunctions()

    def getInstructionAt(self, addr):
        return self.getListing().getInstructionAt(addr)

    def getInstructionContaining(self, addr):
        return self.getListing().getInstructionContaining(addr)

    def getInstructions(self, start=None, end=None):
        return self.getListing().getInstructions(start, end)

    def getSymbols(self, name=None):
        return self.getSymbolTable().getSymbols(name)

    def getAllSymbols(self):
        return self.getSymbolTable().getAllSymbols()

    def getSymbol(self, name):
        return self.getSymbolTable().getSymbol(name)

    def getPrimarySymbol(self, addr):
        return self.getSymbolTable().getPrimarySymbol(addr)

    def getGlobalSymbols(self):
        """All symbols (Ghidra scripts use this spelling for the
        flat symbol list); delegates to ``SymbolTable.getSymbols``."""
        return self.getSymbolTable().getSymbols()

    def getDataTypes(self):
        return self.getDataTypeManager().getAllDataTypes()

    def getDataType(self, name):
        return self.getDataTypeManager().getDataType(name)

    def getReferencesTo(self, addr):
        return self.getReferenceManager().getReferencesTo(addr)

    def getReferencesFrom(self, addr):
        return self.getReferenceManager().getReferencesFrom(addr)

    def getExternalLocations(self, name=None):
        return self.getExternalManager().getExternalLocations(name)

    def getExternalLibraries(self):
        return self.getExternalManager().getExternalLibraries()

    def getBlocks(self):
        return self.getMemory().getBlocks()

    def getBlock(self, name_or_addr):
        return self.getMemory().getBlock(name_or_addr)

    def getByte(self, addr):
        return self.getMemory().getByte(addr)

    def getBytes(self, addr, buf_or_length):
        """Read bytes: ``getBytes(addr, length)`` returns ``bytes``;
        ``getBytes(addr, bytearray)`` fills the buffer in place and
        returns the count written."""
        return self.getMemory().getBytes(addr, buf_or_length)

    # -- mutators backed by the idc verb -----------------------------
    def setComment(self, addr, comment, repeatable=False):
        return self.getListing().setComment(addr, comment, repeatable)

    def setPlateComment(self, addr, comment):
        return self.setComment(addr, comment)

    def setPreComment(self, addr, comment):
        return self.setComment(addr, comment)

    def setPostComment(self, addr, comment):
        return self.setComment(addr, comment)

    def setEOLComment(self, addr, comment):
        return self.setComment(addr, comment)

    def createLabel(self, addr, name, source=None):
        """Create/rename the label at `addr` via ``idc`` ``set_name``.

        One name per address in this host: at a function entry this
        renames the function, elsewhere it creates/renames a data
        symbol. Returns the resulting :class:`Symbol` or ``None``.
        """
        return self.getSymbolTable().createLabel(addr, name, source)

    def removeLabel(self, *args):
        raise NotImplementedError(
            "FlatProgramAPI.removeLabel: the host has no label-deletion "
            "operation (names are one per address; createLabel/set_name "
            "can rename but not remove one)"
        )

    def startTransaction(self, description=""):
        return self.currentProgram.startTransaction(description)

    def endTransaction(self, token, commit=True):
        return self.currentProgram.endTransaction(token, commit)

    def runScript(self, *args, **kwargs):
        raise NotImplementedError(
            "FlatProgramAPI.runScript: there is no in-process script "
            "runner in this host — run the script as "
            "`decompilation-craft --python SCRIPT --file DB` instead"
        )
