#!/bin/sh
# Build the IDA Wine shims (ida64.exe EA64 + ida.exe EA32) and the
# sample plugin DLL. Both are x86-64 PEs from the same shim.c; the
# EA32 build narrows ea_t to uint32_t via -DSHIM_EA32=1 (IDA <=8.4
# style: real EA32 plugins import from the host image named ida.exe).
# Requires MinGW-w64: x86_64-w64-mingw32-gcc
set -eu
cd "$(dirname "$0")"
mkdir -p build
CC=${CC:-x86_64-w64-mingw32-gcc}
"$CC" -O2 -o build/ida64.exe shim.c msvc_decompile.def
x86_64-w64-mingw32-dlltool -d ida64.def -D ida64.exe -l build/libida64.a
"$CC" -O2 -DSHIM_EA32=1 -o build/ida.exe shim.c msvc_decompile.def
x86_64-w64-mingw32-dlltool -d ida32.def -D ida.exe -l build/libida32.a
"$CC" -O2 -shared -o build/sample_ida_plugin.dll sample_ida_plugin.c build/libida64.a
echo "built build/ida64.exe, build/ida.exe and build/sample_ida_plugin.dll"
