#!/usr/bin/env bash
# Builds the asm crypto module (asm/obj/crypto/*.obj, asm/obj/crypto.lib) and asm/bin/cryptotest.exe.
set -euo pipefail
cd "$(dirname "$0")"

MSVC="C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC/14.42.34433/bin/Hostx64/x64"
SDKLIB="C:/Program Files (x86)/Windows Kits/10/Lib/10.0.22621.0/um/x64"
ML="$MSVC/ml64.exe"
LINK="$MSVC/link.exe"
LIB="$MSVC/lib.exe"

MODULES="sha256 hmac aesgcm x25519 noise rand"
TESTS="main harness t_hash t_gcm t_x25519 t_noise t_speed"

mkdir -p obj/crypto obj/cryptotest bin
objs=()
for m in $MODULES; do
  [ -f "crypto/$m.asm" ] || continue
  (cd crypto && "$ML" -nologo -c -Zi -Fo"../obj/crypto/$m.obj" "$m.asm") >/dev/null || {
    (cd crypto && "$ML" -nologo -c -Fo"../obj/crypto/$m.obj" "$m.asm"); exit 1; }
  objs+=("obj/crypto/$m.obj")
done
"$LIB" -nologo -OUT:obj/crypto.lib "${objs[@]}"

tobjs=()
for t in $TESTS; do
  [ -f "crypto/test/$t.asm" ] || continue
  (cd crypto/test && "$ML" -nologo -c -Zi -Fo"../../obj/cryptotest/$t.obj" "$t.asm") >/dev/null || {
    (cd crypto/test && "$ML" -nologo -c -Fo"../../obj/cryptotest/$t.obj" "$t.asm"); exit 1; }
  tobjs+=("obj/cryptotest/$t.obj")
done
"$LINK" -nologo -SUBSYSTEM:CONSOLE -ENTRY:start -NODEFAULTLIB -LARGEADDRESSAWARE -DEBUG -INCREMENTAL:NO \
  -OUT:bin/cryptotest.exe "${tobjs[@]}" obj/crypto.lib \
  "$SDKLIB/kernel32.lib" "$SDKLIB/bcrypt.lib"
echo "built bin/cryptotest.exe"
