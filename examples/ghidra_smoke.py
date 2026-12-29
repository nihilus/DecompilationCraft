# PyGhidra-style smoke script for the Ghidra shim (docs/GHIDRA_API.md).
#
# Run (the host loads the database; --python is the "headless" runner):
#   decompilation-craft --python examples/ghidra_smoke.py \
#       --file examples/wasm/add.wasm
#
# In real PyGhidra this shape is:
#   flat = FlatProgramAPI(currentProgram)  # or the injected global
#   for f in currentProgram.getFunctionManager().getFunctions(): ...
#   iface = DecompInterface(); iface.openProgram(currentProgram)
#   res = iface.decompileFunction(f, 120, monitor)
#   print(res.getDecompiledFunction().getC())

from ghidra import openProgram
from ghidra.decompiler import DecompInterface


def main():
    program = openProgram("examples/wasm/add.wasm")
    print("PROGRAM", program.getName(), program.getExecutablePath())

    funcs = list(program.getFunctionManager().getFunctions())
    print("FUNCS", [(f.getName(), str(f.getEntryPoint())) for f in funcs])
    assert funcs, "no functions in database"
    assert any(f.getName() == "add" for f in funcs), funcs

    iface = DecompInterface()
    assert iface.openProgram(program)
    first = funcs[0]
    results = iface.decompileFunction(first, 120, None)
    assert results.getDecompiledFunction() is not None, results.getErrorMessage()
    c_text = results.getDecompiledFunction().getC()
    print("DECOMP-START")
    print(c_text)
    print("DECOMP-END")
    assert "add" in c_text, c_text

    # Short alias spelling.
    again = iface.decompile(first)
    assert again.getDecompiledFunction().getC() == c_text

    instructions = program.getListing().getInstructionsInFunction(first)
    print("INSTRUCTIONS", len(instructions))
    for ins in instructions:
        print(" ", ins.getAddress(), ins.getMnemonicString(), ins.toString())
    assert instructions, "no instructions in first function"

    blocks = program.getMemory().getBlocks()
    print("BLOCKS", [(b.getName(), str(b.getStart())) for b in blocks])
    print("GHIDRA_SMOKE_OK")


if __name__ == "__main__":
    main()
