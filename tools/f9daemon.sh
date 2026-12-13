#!/usr/bin/env bash
# Keeps Roblox alive with AAA/BBB/CCC printing in F9 console.
# Relaunches every time the game dies (~20s lifecycle).
cd /home/jaydenj/Documents/Strata/Workspace/luaria
while true; do
  for p in $(pgrep -x mocktail); do exe=$(readlink /proc/$p/exe 2>/dev/null); case "$exe" in *mocktail*) kill -9 "$p";; esac; done
  for p in $(pgrep -x Main); do kill -9 "$p"; done
  sleep 0.5
  setsid --fork env WAYLAND_DISPLAY=wayland-1 XDG_SESSION_TYPE=wayland \
    XDG_RUNTIME_DIR=/run/user/1000 LD_LIBRARY_PATH=/usr/lib/mocktail \
    MOCKTAIL_NATIVE_LOGIN=0 /usr/lib/mocktail/mocktail --graphics opengl \
    --launch-uri "roblox://placeId=7922773201" > /tmp/mocktail16.log 2>&1
  pid=""; t0=$(date +%s)
  for i in $(seq 1 4000); do pid=$(pgrep -x Main|head -1); [ -n "$pid" ] && break; sleep 0.01; done
  sleep 5
  ./target/release/luaria-cli hook-undump --pid=$pid 2>/dev/null
  env LUARIA_CONTAINER=1 LUARIA_SEM_SONDA=1 LUARIA_SEM_PATCH=1 \
    LUARIA_TRAILER_C=1947670640 LUARIA_TRAILER_D=1971182658 \
    LUARIA_RICH=1 LUARIA_SEM_REMAP=1 LUARIA_SEM_PRELUDE=1 LUARIA_WRAP=0 \
    LUARIA_DIAG_G=1 LUARIA_PMX=1 \
    LUARIA_FFLAGS=LuauCompileFastpcall=true,LuauEmitCallFeedback=false,LuauBytecodeCostModel=false,LuauCompileEmitVectorDouble=false \
    timeout 45 ./target/release/luaria-cli exec /tmp/f9min.luau --pid=$pid > /tmp/motor_burst.log 2>&1
  # Game dies ~1-2s after motor exit. Wait 1s then check.
  sleep 1
  if ! kill -0 $pid 2>/dev/null; then
    echo "$(date +%H:%M:%S) game died, relaunching..." >> /tmp/f9daemon.log
  else
    echo "$(date +%H:%M:%S) game alive pid=$pid" >> /tmp/f9daemon.log
    # Keep it alive as long as possible — just wait
    sleep 15
  fi
done
