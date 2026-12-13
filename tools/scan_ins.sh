#!/bin/bash
cd /home/jaydenj/Documents/Strata/Workspace/luaria
PID=114950
for ins in $(seq 0 91); do
  if ! ps -p $PID >/dev/null 2>&1; then
    setsid --fork env WAYLAND_DISPLAY=wayland-1 XDG_SESSION_TYPE=wayland XDG_RUNTIME_DIR=/run/user/1000 LD_LIBRARY_PATH=/usr/lib/mocktail MOCKTAIL_NATIVE_LOGIN=0 /usr/lib/mocktail/mocktail --graphics opengl >> /tmp/mocktail6.log 2>&1
    sleep 25
    PID=$(pgrep -x Main | head -1)
    echo "restarted pid=$PID"
  fi
  out=$(LUARIA_INS=$ins ./target/release/luaria-cli exec /tmp/rich.luau --pid=$PID 2>&1 | tail -2)
  if echo "$out" | grep -q RICH_OK; then
    echo "HIT ins=$ins: $out"
    break
  fi
  echo "ins=$ins: $(echo "$out" | head -1)"
done
