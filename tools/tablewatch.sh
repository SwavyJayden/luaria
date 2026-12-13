#!/usr/bin/env bash
set -u
cd /home/jaydenj/Documents/Strata/Workspace/luaria
for p in $(pgrep -x mocktail); do exe=$(readlink /proc/$p/exe 2>/dev/null); case "$exe" in *mocktail*) kill -9 "$p";; esac; done
for p in $(pgrep -x Main); do kill -9 "$p"; done
sleep 1
setsid --fork env WAYLAND_DISPLAY=wayland-1 XDG_SESSION_TYPE=wayland \
  XDG_RUNTIME_DIR=/run/user/1000 LD_LIBRARY_PATH=/usr/lib/mocktail \
  MOCKTAIL_NATIVE_LOGIN=0 /usr/lib/mocktail/mocktail --graphics opengl \
  --launch-uri "roblox://placeId=7922773201" > /tmp/mocktail16.log 2>&1
pid=""; for i in $(seq 1 4000); do pid=$(pgrep -x Main|head -1); [ -n "$pid" ] && break; sleep 0.01; done
t0=$(date +%s)
echo "Main pid=$pid"
base=$(grep -m1 rwxp /proc/$pid/maps | cut -d- -f1)
base=$((16#$base))
echo "base=$(printf %#x $base)"
for t in 5 20 60 120; do
  while [ $(date +%s) -lt $((t0+t)) ]; do sleep 1; done
  python3 - "$pid" "$base" <<'PY'
import sys, os
pid, base = int(sys.argv[1]), int(sys.argv[2])
fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
for name, va in (("VM2", 0x6e8c3c0), ("VM1", 0x6e8cbc0)):
    addr = base + va
    data = os.pread(fd, 110*8, addr)
    filled = [(i, int.from_bytes(data[i*8:i*8+8], "little") - base) for i in range(110)]
    nz = [(i, h) for i, h in filled if h]
    print(f"t={name}: {len(nz)}/110 filled; first12={[ (i, hex(h)) for i,h in nz[:12] ]}")
os.close(fd)
PY
done
kill -9 $pid 2>/dev/null
