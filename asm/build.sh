#!/usr/bin/env bash
# Builds asm/bin/server.exe with ml64 + link (no CRT), linking asm/obj/crypto.lib.
# Usage: [OUT=bin/other.exe] ./build.sh [debug]
# debug: assembles with -DDEBUG (traps on misaligned calls) and keeps symbols.
set -euo pipefail
cd "$(dirname "$0")"

MSVC="C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC/14.42.34433/bin/Hostx64/x64"
LIB="C:/Program Files (x86)/Windows Kits/10/Lib/10.0.22621.0/um/x64"
ML="$MSVC/ml64.exe"
LINK="$MSVC/link.exe"   # never the `link` on PATH (Git coreutils)

OUT="${OUT:-bin/server.exe}"
flags=(-nologo -Cp -W3 -Zi -Icommon -Iserver -Icrypto)
[[ "${1:-}" == debug ]] && flags+=(-DDEBUG)

mkdir -p obj bin
# the crypto module is owned by build-crypto.sh; build it only if it is missing
[[ -f obj/crypto.lib ]] || ./build-crypto.sh
objs=()
for src in common/*.asm server/*.asm; do
    obj="obj/$(basename "${src%.asm}").obj"
    "$ML" "${flags[@]}" -c "-Fo$obj" "$src" >/dev/null || { "$ML" "${flags[@]}" -c "-Fo$obj" "$src"; exit 1; }
    objs+=("$obj")
done

"$LINK" -nologo -SUBSYSTEM:CONSOLE -ENTRY:start -NODEFAULTLIB -DEBUG -MAP:"${OUT%.exe}.map" \
    -OUT:"$OUT" "${objs[@]}" obj/crypto.lib \
    "$LIB/kernel32.lib" "$LIB/ws2_32.lib" "$LIB/mswsock.lib" "$LIB/bcrypt.lib"
echo "built $OUT ($(stat -c %s "$OUT") bytes)"
