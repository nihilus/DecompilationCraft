#!/bin/sh
# Build the GekkoHR plugin (~/sdks/plugins/ida-gekko-pseudocode) with
# MinGW against this shim's import library (build/libida64.a), for
# Wine drive.py runs. The upstream CMakeLists.txt refuses non-MSVC
# Windows builds, so this compiles the four sources directly.
#
# SDK 9 site defines (src/cmake/idasdkConfig.cmake:254-267,305-306):
# __NT__ selects the Windows branch in pro.h:39-49/294-310; without
# it a MinGW compile defines neither _MSC_VER nor __linux__, pro.h
# #errors out and idaman/ida_export stay undefined, surfacing
# downstream as "'qalloc_or_throw' was not declared" (pro.h:2196-2201
# are unconditional declarations once __NT__ is set). __EA64__=1
# selects 64-bit ea_t; __IDP__ is the SDK plugin-kind define.
# Includes: SDK include/ plus the SDK root (src/), per
# idasdkConfig.cmake:300. -w matches the SDK non-MSVC addon default
# (:450). -static-libgcc/-static-libstdc++ keep Wine from needing
# libgcc_s_seh-1.dll/libstdc++-6.dll next to the plugin.
set -eu
cd "$(dirname "$0")"
IDASDK9=${IDASDK9:-"$HOME/sdks/ida-sdk-9x/src"}
GEKKO_SRC=${GEKKO_SRC:-"$HOME/sdks/plugins/ida-gekko-pseudocode/src"}
CXX=${CXX:-x86_64-w64-mingw32-g++}
OUT=${OUT:-build/GekkoHR.dll}
mkdir -p build/gekko-obj
[ -f build/libida64.a ] || ./build.sh
DEFS="-D__NT__ -D__EA64__=1 -D__IDP__"
INCS="-I$IDASDK9/include -I$IDASDK9"
OBJS=""
for f in const_type_toggle_action selection_mass_type_action \
         ida_gekko_pseudocode wiiu_save_prolog; do
    "$CXX" -std=c++17 -O2 -w $DEFS $INCS \
        -c "$GEKKO_SRC/$f.cpp" -o "build/gekko-obj/$f.o"
    OBJS="$OBJS build/gekko-obj/$f.o"
done
"$CXX" -shared -static-libgcc -static-libstdc++ -o "$OUT" $OBJS build/libida64.a
echo "built $OUT"
