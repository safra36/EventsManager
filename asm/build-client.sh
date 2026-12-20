#!/usr/bin/env bash
# Builds the assembly client library (asm/obj/client.lib) and its tools (asm/bin/bench.exe,
# asm/bin/emcli.exe). Usage: ./build-client.sh [debug]
# debug: assembles with -DDEBUG (traps on misaligned calls). Needs asm/obj/crypto.lib
# (./build-crypto.sh). asm/common is compiled into obj/client/common so the broker build's
# objects are never touched.
set -euo pipefail
cd "$(dirname "$0")"

MSVC="C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC/14.42.34433/bin/Hostx64/x64"
SDKLIB="C:/Program Files (x86)/Windows Kits/10/Lib/10.0.22621.0/um/x64"
ML="$MSVC/ml64.exe"
LINK="$MSVC/link.exe"   # never the `link` on PATH (Git coreutils)
LIBEXE="$MSVC/lib.exe"

flags=(-nologo -Cp -W3 -Zi -Icommon -Icrypto -Iclient -Iclient/apps)
[[ "${1:-}" == debug ]] && flags+=(-DDEBUG)

[ -f obj/crypto.lib ] || { echo "obj/crypto.lib missing: run ./build-crypto.sh first"; exit 1; }
mkdir -p obj/client/common obj/client/apps bin

asm() { # asm <src> <obj>
    "$ML" "${flags[@]}" -c "-Fo$2" "$1" >/dev/null || { "$ML" "${flags[@]}" -c "-Fo$2" "$1"; exit 1; }
}

lobjs=()
for m in buf mem fmt crash; do
    asm "common/$m.asm" "obj/client/common/$m.obj"
    lobjs+=("obj/client/common/$m.obj")
done
for src in client/*.asm; do
    obj="obj/client/$(basename "${src%.asm}").obj"
    asm "$src" "$obj"
    lobjs+=("$obj")
done
"$LIBEXE" -nologo -OUT:obj/client.lib "${lobjs[@]}"

asm client/apps/out.asm obj/client/apps/out.obj
sys=("$SDKLIB/kernel32.lib" "$SDKLIB/ws2_32.lib" "$SDKLIB/mswsock.lib" "$SDKLIB/bcrypt.lib")
for app in bench emcli; do
    srcs=(client/apps/$app.asm client/apps/${app}_*.asm)
    objs=(obj/client/apps/out.obj)
    for src in "${srcs[@]}"; do
        [ -f "$src" ] || continue
        obj="obj/client/apps/$(basename "${src%.asm}").obj"
        asm "$src" "$obj"
        objs+=("$obj")
    done
    [ -f "client/apps/$app.asm" ] || continue
    "$LINK" -nologo -SUBSYSTEM:CONSOLE -ENTRY:start -NODEFAULTLIB -DEBUG -INCREMENTAL:NO -LARGEADDRESSAWARE \
        -MAP:bin/$app.map -OUT:bin/$app.exe "${objs[@]}" obj/client.lib obj/crypto.lib "${sys[@]}"
    echo "built bin/$app.exe ($(stat -c %s bin/$app.exe) bytes)"
done
