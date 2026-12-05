#!/bin/sh
# render.sh <file.svg|file.html> <width> <height> [out.png]  - Edge headless screenshot at 2x (own profile, no network needed)
in="$1"; w="$2"; h="$3"; out="${4:-${in%.*}.png}"
UD="$TEMP\edgeprof"
"/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" --headless=new --disable-gpu --user-data-dir="$UD" --hide-scrollbars \
  --force-device-scale-factor=${SCALE:-2} --window-size=$w,$h --virtual-time-budget=3000 --screenshot="$(cygpath -w "$out")" "file:///$(cygpath -m "$in" | sed 's/ /%20/g')" 2>&1 | grep -o "[0-9]* bytes written"
