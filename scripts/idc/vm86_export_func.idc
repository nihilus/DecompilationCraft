// ---------------------------------------------------------------------
// Vendored from: https://github.com/tboox/vm86/blob/master/idc/export_func.idc
// License: Apache-2.0
// Copyright 2014-2017 TBOOX Open Source Group (LICENSE.md appendix; NOTICE.md: The TBOOX Open Source Group)
// Purpose: function export (GetFunctionName, FirstFuncFchunk, FindFuncEnd, GenerateFile).
// Compat (decompilation-craft --idc): see VENDOR.md in this directory.
// Compat status: FAIL verbatim (#include/auto-main core gaps); shimmed runs to AskFile/fopen gap. Requires: fopen/GenerateFile, `here` seeding, AskFile==0 string/int compare semantics.
// Original file follows verbatim below this header.
// ---------------------------------------------------------------------
#include "idc.idc"

static main()
{
	auto funcname = GetFunctionName(here);
	Message("export: func: %s: ..\n", funcname);
	if (funcname == "")
	{
		Warning("export: no function");
		return;
	}

	auto filename = AskFile(1, "*.asm", "asm file");
	if (filename == 0)
	{
		Warning("export: no file!\n");
		return;
	}

	auto file = fopen(filename, "w");
	if (file == 0)
	{
		Warning("export: open file %s failed\n", filename);
		return;
	}

	auto be = FirstFuncFchunk(here);
	auto ee = FindFuncEnd(here);
	GenerateFile(OFILE_ASM, file, be, ee, 0);
	fclose(file);

	Message("export: func: %s: ok\n", funcname);
}
