#!/usr/bin/env bash
# Non-blocking F9 runner: launches client, hooks, detaches motor, returns
# immediately. Poll results with: cat /tmp/f9_status.log
set -u
cd /home/jaydenj/Documents/Strata/Workspace/luaria
PLACE="${1:-7922773201}"
CHUNK="${2:-/tmp/f9min.luau}"
EXTRA_ENV="${3:-}"
LOG="${4:-/tmp/motor_burst.log}"

for p in $(pgrep -x mocktail); do
  exe=$(readlink "/proc/$p/exe" 2>/dev/null)
  case "$exe" in *mocktail*) kill -9 "$p";; esac
done
stale=$(pgrep -x Main | tr '\n' '|')
for p in $(pgrep -x Main); do kill -9 "$p"; done
sleep 0.5
setsid --fork env WAYLAND_DISPLAY=wayland-1 XDG_SESSION_TYPE=wayland \
  XDG_RUNTIME_DIR=/run/user/1000 LD_LIBRARY_PATH=/usr/lib/mocktail \
  MOCKTAIL_NATIVE_LOGIN=0 /usr/lib/mocktail/mocktail --graphics opengl \
  --launch-uri "roblox://placeId=$PLACE" > /tmp/mocktail16.log 2>&1
pid=""
for _ in $(seq 1 6000); do
  for cand in $(pgrep -x Main); do
    case "|$stale" in *"|$cand|"*) continue;; esac
    pid=$cand; break 2
  done
  sleep 0.01
done
if [ -z "$pid" ]; then echo "FAIL: Main did not start" > /tmp/f9_status.log; exit 1; fi
echo "$pid" > /tmp/f9_game.pid
# Arm the hook ASAP: boot-time luaD_call traffic is what feeds the pause wait.
# Retry until the payload is mapped (early Main = payload not yet loaded).
hook_ok=no
for _ in $(seq 1 40); do
  if timeout 10 ./target/release/luaria-cli hook-undump --pid="$pid" > /tmp/f9_hook.log 2>&1; then
    hook_ok=yes; break
  fi
  sleep 0.5
done
if [ "$hook_ok" != yes ]; then
  echo "FAIL: hook-undump" > /tmp/f9_status.log; tail -3 /tmp/f9_hook.log >> /tmp/f9_status.log; exit 1
fi
# Motor fully detached: setsid + nohup, stdout to log. Runner returns now.
setsid --fork nohup env $EXTRA_ENV \
  LUARIA_CONTAINER=1 LUARIA_SEM_SONDA=1 LUARIA_SEM_PATCH=1 \
  LUARIA_TRAILER_C=1947670640 LUARIA_TRAILER_D=1971182658 \
  LUARIA_RICH=1 LUARIA_SEM_REMAP=1 LUARIA_SEM_PRELUDE=1 LUARIA_WRAP=0 \
  LUARIA_DIAG_G=1 LUARIA_PMX=1 LUARIA_SETTLE=4 \
  LUARIA_FFLAGS=LuauCompileFastpcall=true,LuauEmitCallFeedback=false,LuauBytecodeCostModel=false,LuauCompileEmitVectorDouble=false \
  timeout 100 ./target/release/luaria-cli exec "$CHUNK" --pid="$pid" \
  > "$LOG" 2>&1 < /dev/null &
echo "RUNNING pid=$pid log=$LOG extra=[$EXTRA_ENV]" > /tmp/f9_status.log
