#!/usr/bin/env bash
# One-shot F9 proof: launch, inject f9min, verify prints, leave game running.
set -u
cd /home/jaydenj/Documents/Strata/Workspace/luaria
PLACE="${1:-7922773201}"
CHUNK="${2:-/tmp/f9min.luau}"
for p in $(pgrep -x mocktail); do
  exe=$(readlink "/proc/$p/exe" 2>/dev/null)
  case "$exe" in *mocktail*) kill -9 "$p";; esac
done
for p in $(pgrep -x Main); do kill -9 "$p"; done
sleep 0.5
setsid --fork env WAYLAND_DISPLAY=wayland-1 XDG_SESSION_TYPE=wayland \
  XDG_RUNTIME_DIR=/run/user/1000 LD_LIBRARY_PATH=/usr/lib/mocktail \
  MOCKTAIL_NATIVE_LOGIN=0 /usr/lib/mocktail/mocktail --graphics opengl \
  --launch-uri "roblox://placeId=$PLACE" > /tmp/mocktail16.log 2>&1
pid=""
for _ in $(seq 1 4000); do
  pid=$(pgrep -x Main | head -1)
  [ -n "$pid" ] && break
  sleep 0.01
done
if [ -z "$pid" ]; then echo "FAIL: Main did not start"; exit 1; fi
echo "$pid" > /tmp/f9_game.pid
echo "Main pid=$pid"
./target/release/luaria-cli hook-undump --pid="$pid" > /tmp/f9_hook.log 2>&1 || {
  echo "FAIL: hook-undump"; tail -5 /tmp/f9_hook.log; exit 1;
}
env LUARIA_CONTAINER=1 LUARIA_SEM_SONDA=1 LUARIA_SEM_PATCH=1 \
  LUARIA_TRAILER_C=1947670640 LUARIA_TRAILER_D=1971182658 \
  LUARIA_RICH=1 LUARIA_SEM_REMAP=1 LUARIA_SEM_PRELUDE=1 LUARIA_WRAP=0 \
  LUARIA_DIAG_G=1 LUARIA_PMX=1 LUARIA_SETTLE=4 \
  LUARIA_FFLAGS=LuauCompileFastpcall=true,LuauEmitCallFeedback=false,LuauBytecodeCostModel=false,LuauCompileEmitVectorDouble=false \
  timeout 60 ./target/release/luaria-cli exec "$CHUNK" --pid="$pid" \
  > /tmp/motor_burst.log 2>&1
rc=$?
echo "motor rc=$rc"
grep -a "restaurado\|WARNING\|trace: cnt\|\[exec\] ok" /tmp/motor_burst.log | tail -6
prints=$(grep -a "CreatorOutput.*AAA\|CreatorOutput.*BBB\|CreatorOutput.*CCC" /tmp/mocktail16.log | sed 's/.*CreatorOutput] //')
printf '%s\n' "$prints"
alive=no
kill -0 "$pid" 2>/dev/null && alive=yes
echo "immediate: game_alive=$alive"
if printf '%s' "$prints" | grep -q AAA && [ "$alive" = yes ]; then
  echo "F9_PRINT=PASS"
  exit 0
fi
echo "F9_PRINT=FAIL"
exit 1
