#!/usr/bin/env bash
set -u
cd /home/jaydenj/Documents/Strata/Workspace/luaria
PLACE="${1:-7922773201}"
CHUNK="${2:-/tmp/arith.luau}"
EXTRA_ENV="${EXTRA_ENV:-}"
for p in $(pgrep -x mocktail); do exe=$(readlink /proc/$p/exe 2>/dev/null); case "$exe" in *mocktail*) kill -9 "$p";; esac; done
for p in $(pgrep -x Main); do kill -9 "$p"; done
sleep 1
setsid --fork env WAYLAND_DISPLAY=wayland-1 XDG_SESSION_TYPE=wayland \
  XDG_RUNTIME_DIR=/run/user/1000 LD_LIBRARY_PATH=/usr/lib/mocktail \
  MOCKTAIL_NATIVE_LOGIN=0 /usr/lib/mocktail/mocktail --graphics opengl \
  --launch-uri "roblox://placeId=$PLACE" > /tmp/mocktail16.log 2>&1
pid=""; t0=$(date +%s%N)
for i in $(seq 1 4000); do pid=$(pgrep -x Main|head -1); [ -n "$pid" ] && break; sleep 0.01; done
t1=$(date +%s%N)
echo "Main pid=$pid appeared $(( (t1-t0)/1000000 ))ms after launch"
# deixa o jogo carregar por completo antes do motor: print passa pelo anel
# CreatorOutput (linha limpa com timestamp) em vez do write cru no stdout.
sleep "${BOOT_WAIT:-3}"
./target/release/luaria-cli hook-undump --pid=$pid || echo "[burst] hook-undump FAILED"
env LUARIA_CONTAINER=1 LUARIA_SEM_SONDA=1 LUARIA_SEM_PATCH=1 \
  LUARIA_TRAILER_C=1947670640 LUARIA_TRAILER_D=1971182658 $EXTRA_ENV \
  timeout "${MOTOR_TIMEOUT:-60}" ./target/release/luaria-cli exec "$CHUNK" --pid=$pid > /tmp/motor_burst.log 2>&1
mexit=$?
t2=$(date +%s%N)
echo "motor exit=$mexit at +$(( (t2-t1)/1000000 ))ms"
# watch for death for 20s
for i in $(seq 1 200); do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "Main DIED at +$(( ($(date +%s%N)-t1)/1000000 ))ms after launch (+$(( ($(date +%s%N)-t2)/1000000 ))ms after motor exit)"
    exit 0
  fi
  sleep 0.1
done
echo "Main ALIVE 20s after motor exit"
